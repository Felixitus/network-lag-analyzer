"""FRITZ!Box connection: login (SID), TR-064 (WAN rates, link rate, host list), capture URL.

Prerequisites on the FRITZ!Box:
* Home Network → Network → Network Settings → "Allow access for applications" (TR-064)
* A FRITZ!Box user with the "FRITZ!Box Settings" permission (for packet capture)

Only read-only actions are performed. Because of `snaplen` the capture contains
packet headers only.
"""
from __future__ import annotations

import hashlib
import logging
import re
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from urllib.parse import quote

import httpx

log = logging.getLogger(__name__)

SOAP_ENV = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
    's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
    '<s:Body><u:{action} xmlns:u="{service}">{args}</u:{action}></s:Body></s:Envelope>'
)

SVC_WAN_COMMON = "urn:dslforum-org:service:WANCommonInterfaceConfig:1"
SVC_HOSTS = "urn:dslforum-org:service:Hosts:1"
SVC_DEVICEINFO = "urn:dslforum-org:service:DeviceInfo:1"
SVC_DSL = "urn:dslforum-org:service:WANDSLInterfaceConfig:1"
SVC_WAN_IP = "urn:dslforum-org:service:WANIPConnection:1"
SVC_WAN_PPP = "urn:dslforum-org:service:WANPPPConnection:1"
DEFAULT_CONTROL = {
    SVC_WAN_COMMON: "/upnp/control/wancommonifconfig1",
    SVC_HOSTS: "/upnp/control/hosts",
    SVC_DEVICEINFO: "/upnp/control/deviceinfo",
    SVC_DSL: "/upnp/control/wandslifconfig1",
    SVC_WAN_IP: "/upnp/control/wanipconnection1",
    SVC_WAN_PPP: "/upnp/control/wanpppconn1",
}
IFACE_RE = re.compile(r"^[A-Za-z0-9_\-\.]{1,32}$")


class FritzError(Exception):
    pass


class FritzActionUnsupported(FritzError):
    """The FRITZ!Box does not offer this TR-064 action (UPnP error 401 "Invalid Action")."""


def compute_login_response(challenge: str, password: str) -> str:
    """Response to the PBKDF2 login challenge (FRITZ!OS 7.24 and newer).

    The older MD5 scheme is deliberately not supported: anyone on the LAN who sees one
    MD5 challenge and response can brute-force the password offline."""
    if not challenge.startswith("2$"):
        raise FritzError("FRITZ!OS older than 7.24 (MD5 login only) is not supported - please update the FRITZ!Box")
    _, it1, salt1, it2, salt2 = challenge.split("$")
    h1 = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt1), int(it1))
    h2 = hashlib.pbkdf2_hmac("sha256", h1, bytes.fromhex(salt2), int(it2))
    return f"{salt2}${h2.hex()}"


def _xml_fault(content: bytes) -> tuple[str | None, str]:
    try:
        root = _strip_ns(ET.fromstring(content))
    except ET.ParseError:
        return None, ""
    return _xml_text(root, "errorCode"), _xml_text(root, "errorDescription") or ""


def _newest_rate(history: str | None) -> float | None:
    first = (history or "").split(",")[0].strip()
    return float(first) if first.isdigit() else None


def _int_list(text: str | None) -> list[int | None]:
    """'5,12,,7' → [5, 12, None, 7]: comma separated numbers as the box sends its histories."""
    return [int(x) if x.strip().lstrip("-").isdigit() else None for x in (text or "").split(",")] if text else []


def _int(v: str | None) -> int | None:
    return int(v) if v not in (None, "") and str(v).lstrip("-").isdigit() else None


# Per-tone SNR: 0 marks a tone group the direction does not use, 255 one without a value
# (ITU-T G.997.1). Both are "not measured", never a value.
SNR_NO_VALUE = (0, 255)
TONE_KHZ = 4.3125                  # VDSL2 sub-carrier spacing


def _xml_text(root: ET.Element, tag: str) -> str | None:
    el = root.find(f".//{tag}")
    return el.text if el is not None else None


def _strip_ns(root: ET.Element) -> ET.Element:
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


@dataclass
class HostEntry:
    ip: str | None
    mac: str | None
    name: str | None
    active: bool
    interface: str | None


class FritzClient:
    """Synchronous client (used via threads in the main process, directly in the capture process)."""

    def __init__(self, host: str, username: str, password: str, tr064_port: int = 49000, timeout: float = 8.0):
        # "fritz.box", "192.168.178.1" or "host:port" - the port only applies to the web UI
        self.web_port: int | None = None
        if host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
            host, port = host.rsplit(":", 1)
            self.web_port = int(port)
        self.host = host
        self.username = username
        self.password = password
        self.tr064_port = tr064_port
        self.timeout = timeout
        self._sid: str | None = None
        self._sid_time = 0.0
        self._control: dict[str, str] | None = None
        self._lock = threading.Lock()
        self._http = httpx.Client(timeout=timeout)
        self.model: str | None = None
        self.firmware: str | None = None
        self._addon_infos = True     # False once the box said it does not know GetAddonInfos

    def close(self) -> None:
        self._http.close()

    # ----------------------------------------------------------------- SID
    @property
    def base(self) -> str:
        return f"http://{self.host}" + (f":{self.web_port}" if self.web_port else "")

    def login(self, force: bool = False) -> str:
        with self._lock:
            if self._sid and not force and time.time() - self._sid_time < 600:
                return self._sid
            r = self._http.get(f"{self.base}/login_sid.lua", params={"version": "2"})
            r.raise_for_status()
            root = ET.fromstring(r.text)
            block = int(_xml_text(root, "BlockTime") or 0)
            if block > 0:
                raise FritzError(f"FRITZ!Box login blocked for {block} s (too many failed attempts)")
            challenge = _xml_text(root, "Challenge") or ""
            user = self.username
            if not user:
                last = root.find(".//User[@last='1']")
                user = last.text if last is not None and last.text else ""
            resp = compute_login_response(challenge, self.password)
            r = self._http.post(f"{self.base}/login_sid.lua", params={"version": "2"},
                                data={"username": user, "response": resp})
            r.raise_for_status()
            root = ET.fromstring(r.text)
            sid = _xml_text(root, "SID") or "0" * 16
            if set(sid) == {"0"}:
                raise FritzError("FRITZ!Box login failed (check user/password)")
            self._sid, self._sid_time = sid, time.time()
            return sid

    def rights(self) -> dict[str, int]:
        """Permissions of the current session (e.g. {'BoxAdmin': 2})."""
        sid = self.login()
        r = self._http.get(f"{self.base}/login_sid.lua", params={"version": "2", "sid": sid})
        root = ET.fromstring(r.text)
        out: dict[str, int] = {}
        rights = root.find(".//Rights")
        if rights is not None:
            names = [e.text for e in rights.findall("Name")]
            accs = [e.text for e in rights.findall("Access")]
            for n, a in zip(names, accs):
                if n:
                    out[n] = int(a or 0)
        return out

    def logout(self) -> None:
        if self._sid:
            try:
                self._http.get(f"{self.base}/login_sid.lua", params={"version": "2", "logout": "1", "sid": self._sid})
            except httpx.HTTPError:
                pass
            self._sid = None

    # ----------------------------------------------------------------- TR-064
    def _load_control_urls(self) -> dict[str, str]:
        if self._control is not None:
            return self._control
        ctrl = dict(DEFAULT_CONTROL)
        try:
            r = self._http.get(f"http://{self.host}:{self.tr064_port}/tr64desc.xml")
            if r.status_code == 200:
                root = _strip_ns(ET.fromstring(r.content))
                for svc in root.iter("service"):
                    st = _xml_text(svc, "serviceType")
                    cu = _xml_text(svc, "controlURL")
                    if st and cu:
                        ctrl[st] = cu
                self.model = _xml_text(root, "modelName") or self.model
        except (httpx.HTTPError, ET.ParseError) as e:
            log.debug("tr64desc.xml not readable: %s", e)
        self._control = ctrl
        return ctrl

    def soap(self, service: str, action: str, args: dict[str, str] | None = None) -> dict[str, str]:
        ctrl = self._load_control_urls()
        url = f"http://{self.host}:{self.tr064_port}{ctrl.get(service, DEFAULT_CONTROL.get(service, ''))}"
        arg_xml = "".join(f"<{k}>{_xml_escape(v)}</{k}>" for k, v in (args or {}).items())
        body = SOAP_ENV.format(action=action, service=service, args=arg_xml)
        r = self._http.post(
            url, content=body.encode("utf-8"),
            headers={"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{service}#{action}"'},
            auth=httpx.DigestAuth(self.username or "", self.password),
        )
        if r.status_code == 401:
            raise FritzError("TR-064: login rejected (401)")
        if r.status_code >= 400:
            # SOAP faults come as HTTP 500; the UPnP error code says what actually went wrong
            code, desc = _xml_fault(r.content)
            msg = f"TR-064 {action}: HTTP {r.status_code}"
            if code:
                msg += f" (UPnP error {code} {desc})" if desc else f" (UPnP error {code})"
            if code == "401":
                raise FritzActionUnsupported(msg)
            raise FritzError(msg)
        root = _strip_ns(ET.fromstring(r.content))
        resp = root.find(f".//{action}Response")
        if resp is None:
            raise FritzError(f"TR-064 {action}: unexpected response")
        return {child.tag: (child.text or "") for child in resp}

    def device_info(self) -> dict[str, str]:
        d = self.soap(SVC_DEVICEINFO, "GetInfo")
        self.model = d.get("NewModelName") or self.model
        self.firmware = d.get("NewSoftwareVersion")
        return d

    def wan_rates(self) -> tuple[float, float]:
        """(download_bps, upload_bps) - total rate averaged by the FRITZ!Box."""
        if self._addon_infos:
            try:
                d = self.soap(SVC_WAN_COMMON, "GetAddonInfos")
                return float(d.get("NewByteReceiveRate") or 0) * 8, float(d.get("NewByteSendRate") or 0) * 8
            except FritzActionUnsupported:
                # FRITZ!OS 8 dropped GetAddonInfos from TR-064 (HTTP 500, "Invalid Action").
                log.info("FRITZ!Box has no GetAddonInfos, using the utilization of GetCommonLinkProperties")
                self._addon_infos = False
        # Same numbers, other place: the newest entry of the utilization history (bytes/s,
        # one value per 5 s, newest first) equals GetAddonInfos' byte rate.
        d = self.soap(SVC_WAN_COMMON, "GetCommonLinkProperties")
        down = _newest_rate(d.get("NewX_AVM-DE_DownstreamCurrentUtilization"))
        up = _newest_rate(d.get("NewX_AVM-DE_UpstreamCurrentUtilization"))
        if down is None or up is None:
            raise FritzError("WAN rate not available: neither GetAddonInfos nor the link utilization")
        return down * 8, up * 8

    def online_monitor(self) -> dict:
        """The box's online monitor: the last 100 s in 5-second steps, newest first, in bit/s.
        Upload split by the box's priority classes (real-time, high, default, low). The box
        names the fields *_bps, but they are bytes per second (max_us is the upload sync rate / 8)."""
        d = self.soap(SVC_WAN_COMMON, "X_AVM-DE_GetOnlineMonitor", {"NewSyncGroupIndex": "0"})

        def bits(key: str) -> list[int | None]:
            return [None if v is None else v * 8 for v in _int_list(d.get(f"New{key}"))]
        return {"down": bits("ds_current_bps"), "up": bits("us_current_bps"),
                "realtime": bits("prio_realtime_bps"), "high": bits("prio_high_bps"),
                "default": bits("prio_default_bps"), "low": bits("prio_low_bps"),
                "mode": d.get("NewSyncGroupMode") or None}

    def addon_infos(self) -> dict:
        """Line rates beside the sync rate: the net rate on layer 2 (what is left for data after
        the DSL framing), the gross rate and - if the provider sends it - the booked tariff."""
        d = self.soap(SVC_WAN_COMMON, "X_AVM-DE_GetAddonInfos")

        def kbit(key: str) -> int | None:
            v = _int(d.get(f"NewX_AVM-DE_{key}"))
            return v // 1000 if v else None          # 0 = not reported
        return {"l2_down_kbit": kbit("L2Downstream"), "l2_up_kbit": kbit("L2Upstream"),
                "sync_down_kbit": kbit("SyncDownstream"), "sync_up_kbit": kbit("SyncUpstream"),
                "tariff_down_kbit": kbit("TariffDataRateDownstream"), "tariff_up_kbit": kbit("TariffDataRateUpstream"),
                "access": d.get("NewX_AVM-DE_WANAccessType") or None}

    def dsl_detail(self) -> dict | None:
        """DSL profile and the SNR of every tone group, plus the box's own line diagnosis.
        None on boxes without DSL. The per-tone values are the box's raw scale (higher = better);
        AVM does not document a unit, so they are shown as such and not turned into dB."""
        try:
            d = self.soap(SVC_DSL, "X_AVM-DE_GetDSLInfo")
        except FritzActionUnsupported:
            return None
        diag = {}
        try:
            diag = self.soap(SVC_DSL, "X_AVM-DE_GetDSLDiagnoseInfo")
        except (FritzActionUnsupported, FritzError):
            pass

        def tones(key: str) -> list[int | None]:
            return [None if v is None or v in SNR_NO_VALUE else v for v in _int_list(d.get(key))]
        loss = _int(diag.get("NewX_AVM-DE_DSLSignalLossTime"))
        cable = _int(diag.get("NewX_AVM-DE_CableNokDistance"))
        return {
            "profile": d.get("NewCurrentProfile") or None, "modulation": d.get("NewModulationType") or None,
            "link": d.get("NewLinkStatus") or None,
            "group_down": _int(d.get("NewSNRGds")) or 1, "group_up": _int(d.get("NewSNRGus")) or 1,
            "snr_down": tones("NewSNRpsds"), "snr_up": tones("NewSNRpsus"),
            "tone_khz": TONE_KHZ,
            # AVM documents no unit for the time of the last signal loss: 0 means none, any other
            # value is passed on as reported instead of being guessed into a date.
            "signal_loss": loss,
            "cable_fault_m": cable or None,          # 0 = none found
            "diagnose_state": diag.get("NewX_AVM-DE_DSLDiagnoseState") or None,
        }

    def link_capacity(self) -> tuple[float | None, float | None]:
        """(down_bps, up_bps) sync/link rate of the WAN line."""
        d = self.soap(SVC_WAN_COMMON, "GetCommonLinkProperties")
        down = float(d.get("NewLayer1DownstreamMaxBitRate") or 0) or None
        up = float(d.get("NewLayer1UpstreamMaxBitRate") or 0) or None
        return down, up

    # ----------------------------------------------------------------- line diagnostics
    def dsl_info(self) -> dict | None:
        """DSL line values, or None on boxes without DSL (cable, fibre, LTE).

        Noise margin and attenuation come in 1/10 dB, rates in kbit/s. The error counters
        are cumulative since the last synchronization."""
        try:
            info = self.soap(SVC_DSL, "GetInfo")
        except FritzActionUnsupported:
            return None
        try:
            stats = self.soap(SVC_DSL, "GetStatisticsTotal")
        except FritzActionUnsupported:
            stats = {}

        def num(d: dict, k: str, scale: float = 1.0) -> float | None:
            v = d.get(k)
            return int(v) / scale if v not in (None, "") and v.lstrip("-").isdigit() else None
        return {
            "status": info.get("NewStatus") or None,
            "down_kbit": num(info, "NewDownstreamCurrRate"), "up_kbit": num(info, "NewUpstreamCurrRate"),
            "down_max_kbit": num(info, "NewDownstreamMaxRate"), "up_max_kbit": num(info, "NewUpstreamMaxRate"),
            "down_snr_db": num(info, "NewDownstreamNoiseMargin", 10), "up_snr_db": num(info, "NewUpstreamNoiseMargin", 10),
            "down_atten_db": num(info, "NewDownstreamAttenuation", 10), "up_atten_db": num(info, "NewUpstreamAttenuation", 10),
            "crc": num(stats, "NewCRCErrors"), "fec": num(stats, "NewFECErrors"),
            "errored_secs": num(stats, "NewErroredSecs"), "severe_secs": num(stats, "NewSeverelyErroredSecs"),
            "retrains": num(stats, "NewLinkRetrain"),
        }

    def wan_status(self) -> dict:
        """Internet connection state and uptime. FRITZ!OS 8 dropped the PPP actions, so the IP
        connection comes first and PPP is only the fallback for older boxes."""
        for svc in (SVC_WAN_IP, SVC_WAN_PPP):
            try:
                d = self.soap(svc, "GetStatusInfo")
            except FritzActionUnsupported:
                continue
            up = d.get("NewUptime")
            return {"status": d.get("NewConnectionStatus") or None,
                    "uptime_s": int(up) if up and up.isdigit() else None,
                    "last_error": d.get("NewLastConnectionError") or None}
        raise FritzError("Connection state not available (neither WANIPConnection nor WANPPPConnection)")

    def device_log(self) -> list[dict]:
        """The FRITZ!Box event log as [{id, group, date, time, msg}], newest first."""
        d = self.soap(SVC_DEVICEINFO, "X_AVM-DE_GetDeviceLogPath")
        path = d.get("NewDeviceLogPath")
        if not path:
            raise FritzError("Event log not available")
        r = self._http.get(f"http://{self.host}:{self.tr064_port}{path}")
        r.raise_for_status()
        root = ET.fromstring(r.content)
        return [{k: _xml_text(ev, k) for k in ("id", "group", "date", "time", "msg")} for ev in root.iter("Event")]

    def host_list(self) -> list[HostEntry]:
        d = self.soap(SVC_HOSTS, "X_AVM-DE_GetHostListPath")
        path = d.get("NewX_AVM-DE_HostListPath")
        if not path:
            raise FritzError("Host list not available")
        r = self._http.get(f"http://{self.host}:{self.tr064_port}{path}")
        r.raise_for_status()
        root = ET.fromstring(r.content)
        out = []
        for item in root.iter("Item"):
            out.append(HostEntry(
                ip=_xml_text(item, "IPAddress") or None,
                mac=(_xml_text(item, "MACAddress") or "").lower() or None,
                name=_xml_text(item, "HostName") or None,
                active=(_xml_text(item, "Active") == "1"),
                interface=_xml_text(item, "InterfaceType") or None,
            ))
        return out

    # ----------------------------------------------------------------- capture
    def capture_url(self, iface: str, snaplen: int, action: str = "Start") -> str:
        if not IFACE_RE.match(iface):
            raise FritzError("Invalid interface name")
        sid = self.login()
        return (f"{self.base}/cgi-bin/capture_notimeout?ifaceorminor={quote(iface)}"
                f"&snaplen={int(snaplen)}&capture={action}&sid={sid}")

    def stop_capture(self, iface: str, snaplen: int) -> None:
        try:
            self._http.get(self.capture_url(iface, snaplen, "Stop"), timeout=5)
        except (httpx.HTTPError, FritzError):
            pass

    def discover_capture_interfaces(self) -> list[str]:
        """Best effort: reads the capture page and looks for interface identifiers."""
        found: list[str] = []
        sid = self.login()
        pages = [
            ("GET", f"{self.base}/capture.lua", {"sid": sid}),
            ("POST", f"{self.base}/data.lua", {"sid": sid, "page": "cap", "xhr": "1", "xhrId": "all"}),
        ]
        for method, url, params in pages:
            try:
                r = (self._http.get(url, params=params) if method == "GET" else self._http.post(url, data=params))
                if r.status_code != 200:
                    continue
                for m in re.finditer(r'(?:ifaceorminor=|"(?:minor|ifacename|iface|name)"\s*:\s*")([0-9]+-[A-Za-z0-9_]+)', r.text):
                    if m.group(1) not in found:
                        found.append(m.group(1))
            except httpx.HTTPError:
                continue
        return found


def _xml_escape(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&apos;"))
