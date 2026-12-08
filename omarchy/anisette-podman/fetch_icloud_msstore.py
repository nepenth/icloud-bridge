#!/usr/bin/env python3
"""Fetch official Microsoft Store iCloud (x64) DLLs directly from Microsoft's Delivery
Optimization API (fe3cr.delivery.mp.microsoft.com) with pinned Microsoft ECC Root CA
verification and SHA-256 package digest validation."""
from __future__ import annotations

import base64
import datetime
import hashlib
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

WU_CAT_ID = "1e4f5d0e-4b36-4f9b-bfbc-9fec63fd0f1e"
PINNED_PACKAGE_SHA256 = {
    "AppleInc.iCloud_15.11.50.0_x64__nzyj5cx40ttqa":
        "65336cb25cb7c5a2f2b5528b3d1c66abb005935743b79e62a77bba4265f0dc4b",
}
SUPPORTED_PFNS = tuple(PINNED_PACKAGE_SHA256.keys())
FE3_CLIENT = "https://fe3cr.delivery.mp.microsoft.com/ClientWebService/client.asmx"
FE3_SECURED = "https://fe3cr.delivery.mp.microsoft.com/ClientWebService/client.asmx/secured"
MS_ECC_ROOT_URL = (
    "https://www.microsoft.com/pkiops/certs/"
    "Microsoft%20ECC%20Product%20Root%20Certificate%20Authority%202018.crt"
)
MS_ECC_ROOT_SHA256 = "caca93b9d23d2b6fa76e8b8471931e0df3ec6f63af3cdbb936c41954a1872326"
MAX_APPX_BYTES = 700 * 1024 * 1024  # 700 MiB safety cap
MAX_EXTRACT_BYTES = 1024 * 1024 * 1024  # 1 GiB zip-bomb safety cap


def _build_fe3_ssl_context(tmp_dir: pathlib.Path) -> ssl.SSLContext:
    with urllib.request.urlopen(MS_ECC_ROOT_URL, timeout=30) as r:
        der = r.read(65536)
    got = hashlib.sha256(der).hexdigest()
    if got != MS_ECC_ROOT_SHA256:
        raise RuntimeError(f"Microsoft ECC Root CA SHA-256 mismatch: {got}")
    der_path = tmp_dir / "ms-ecc-root-2018.der"
    pem_path = tmp_dir / "ms-ecc-root-2018.pem"
    der_path.write_bytes(der)
    subprocess.run(
        ["/usr/bin/openssl", "x509", "-inform", "DER", "-in", str(der_path), "-out", str(pem_path)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    ctx = ssl.create_default_context(cafile=str(pem_path))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _soap_post(url: str, body: str, ctx: ssl.SSLContext) -> str:
    req = urllib.request.Request(
        url,
        data=body.encode("utf-8"),
        headers={"Content-Type": "application/soap+xml; charset=utf-8"},
    )
    with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
        return r.read(4 * 1024 * 1024).decode("utf-8")


def _ts_window() -> tuple[str, str]:
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        (now + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def _get_cookie(ctx: ssl.SSLContext) -> str:
    created, expires = _ts_window()
    xml = f"""<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Header>
    <a:Action s:mustUnderstand="1">http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetCookie</a:Action>
    <a:MessageID>urn:uuid:11111111-1111-1111-1111-111111111111</a:MessageID>
    <a:To s:mustUnderstand="1">{FE3_CLIENT}</a:To>
    <o:Security s:mustUnderstand="1" xmlns:o="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
      <Timestamp xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
        <Created>{created}</Created><Expires>{expires}</Expires>
      </Timestamp>
      <wuws:WindowsUpdateTicketsToken wsu:id="ClientMSA" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wuws="http://schemas.microsoft.com/msus/2014/10/WindowsUpdateAuthorization">
        <TicketType Name="MSA" Version="1.0" Policy="MBI_SSL"><user/></TicketType>
      </wuws:WindowsUpdateTicketsToken>
    </o:Security>
  </s:Header>
  <s:Body>
    <GetCookie xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">
      <lastChange>2020-01-01T00:00:00Z</lastChange>
      <currentTime>{created}</currentTime>
      <protocolVersion>1.81</protocolVersion>
    </GetCookie>
  </s:Body>
</s:Envelope>"""
    resp = _soap_post(FE3_CLIENT, xml, ctx)
    root = ET.fromstring(resp)
    for elem in root.iter():
        if elem.tag.endswith("EncryptedData") and elem.text:
            return elem.text
    raise RuntimeError("failed to retrieve Microsoft FE3 cookie")


def _sync_updates(cookie: str, ctx: ssl.SSLContext) -> tuple[str, str, str, str]:
    created, expires = _ts_window()
    xml = f"""<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Header>
    <a:Action s:mustUnderstand="1">http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/SyncUpdates</a:Action>
    <a:MessageID>urn:uuid:22222222-2222-2222-2222-222222222222</a:MessageID>
    <a:To s:mustUnderstand="1">{FE3_CLIENT}</a:To>
    <o:Security s:mustUnderstand="1" xmlns:o="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
      <Timestamp xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
        <Created>{created}</Created><Expires>{expires}</Expires>
      </Timestamp>
      <wuws:WindowsUpdateTicketsToken wsu:id="ClientMSA" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wuws="http://schemas.microsoft.com/msus/2014/10/WindowsUpdateAuthorization">
        <TicketType Name="MSA" Version="1.0" Policy="MBI_SSL"><user/></TicketType>
      </wuws:WindowsUpdateTicketsToken>
    </o:Security>
  </s:Header>
  <s:Body>
    <SyncUpdates xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">
      <cookie><Expiration>{expires}</Expiration><EncryptedData>{cookie}</EncryptedData></cookie>
      <parameters>
        <ExpressQuery>false</ExpressQuery>
        <InstalledNonLeafUpdateIDs>
          <int>1</int><int>2</int><int>3</int><int>11</int><int>19</int><int>2359974</int><int>5169044</int><int>8788830</int>
          <int>23110993</int><int>23110994</int><int>59830006</int><int>59830007</int><int>59830008</int><int>60484010</int>
          <int>62450018</int><int>62450019</int><int>62450020</int><int>98959022</int><int>98959023</int><int>98959024</int>
          <int>98959025</int><int>98959026</int><int>129905029</int><int>130040030</int><int>130040031</int><int>130040032</int>
          <int>130040033</int><int>138372035</int><int>138372036</int><int>139536037</int><int>158941041</int><int>158941042</int>
          <int>158941043</int><int>158941044</int><int>159123858</int><int>159130928</int><int>164836897</int><int>164847386</int>
        </InstalledNonLeafUpdateIDs>
        <OtherCachedUpdateIDs/>
        <SkipSoftwareSync>false</SkipSoftwareSync>
        <NeedTwoGroupOutOfScopeUpdates>true</NeedTwoGroupOutOfScopeUpdates>
        <FilterAppCategoryIds>
          <CategoryIdentifier><Id>{WU_CAT_ID}</Id></CategoryIdentifier>
        </FilterAppCategoryIds>
        <TreatAppCategoryIdsAsInstalled>true</TreatAppCategoryIdsAsInstalled>
        <AlsoPerformRegularSync>false</AlsoPerformRegularSync>
        <ComputerSpec/>
        <ExtendedUpdateInfoParameters>
          <XmlUpdateFragmentTypes><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType></XmlUpdateFragmentTypes>
          <Locales><string>en-US</string><string>en</string></Locales>
        </ExtendedUpdateInfoParameters>
        <ClientPreferredLanguages><string>en-US</string></ClientPreferredLanguages>
        <ProductsParameters>
          <SyncCurrentVersionOnly>false</SyncCurrentVersionOnly>
          <DeviceAttributes>E:BranchReadinessLevel=CBB&amp;DchuNvidiaGrfxExists=1&amp;ProcessorIdentifier=Intel64%20Family%206&amp;CurrentBranch=rs4_release&amp;DataVer_RS5=1942&amp;FlightRing=Retail&amp;AttrDataVer=57&amp;InstallLanguage=en-US&amp;OEMName_Uncleaned=DELL&amp;InstallationType=Client&amp;FlightingBranchName=&amp;OSSkuId=48&amp;App=WU_STORE&amp;ProcessorManufacturer=GenuineIntel&amp;OEMModel=Inspiron&amp;OSArchitecture=AMD64&amp;UpdateManagementGroup=2&amp;IsDeviceRetailDemo=0&amp;TelemetryLevel=1&amp;DefaultUserRegion=244&amp;DeferFeatureUpdatePeriodInDays=365&amp;Bios=2019&amp;WuClientVer=10.0.22621.1&amp;PausedFeatureStatus=1&amp;Steam=URL:steam%20protocol&amp;Free=gt64&amp;OSVersion=10.0.22621.1&amp;DeviceFamily=Windows.Desktop</DeviceAttributes>
          <CallerAttributes>Interactive=1;IsSeeker=1;Acquisition=1;SheddingAware=1;</CallerAttributes>
          <Products/>
        </ProductsParameters>
      </parameters>
    </SyncUpdates>
  </s:Body>
</s:Envelope>"""
    resp = _soap_post(FE3_CLIENT, xml, ctx)
    root = ET.fromstring(resp)
    id_to_identity: dict[str, tuple[str, str]] = {}
    matches: dict[str, tuple[str, str]] = {}

    for elem in root.iter():
        if elem.tag.endswith("UpdateInfo"):
            uid_el = next((c for c in elem if c.tag.endswith("ID")), None)
            xml_el = next((c for c in elem if c.tag.endswith("Xml")), None)
            if uid_el is None or xml_el is None or not xml_el.text:
                continue
            uid = uid_el.text
            inner = ET.fromstring(f"<root>{xml_el.text}</root>")
            uident = inner.find(".//UpdateIdentity")
            if uident is not None:
                id_to_identity[uid] = (uident.attrib["UpdateID"], uident.attrib.get("RevisionNumber", "1"))
            for apx in inner.findall(".//AppxPackageMetadata"):
                pfn = apx.attrib.get("PackageMoniker", "")
                if pfn in SUPPORTED_PFNS:
                    matches.setdefault(pfn, (uid, ""))
            for f in inner.findall(".//File"):
                pfn = f.attrib.get("InstallerSpecificIdentifier", "") or f.attrib.get("PackageMoniker", "")
                if pfn in SUPPORTED_PFNS:
                    digest = f.attrib.get("Digest", "") if f.attrib.get("DigestAlgorithm", "").upper() == "SHA256" else ""
                    matches[pfn] = (uid, digest or matches.get(pfn, (uid, ""))[1])

    for elem in root.iter():
        if elem.tag.endswith("Update"):
            uid_el = next((c for c in elem if c.tag.endswith("ID")), None)
            xml_el = next((c for c in elem if c.tag.endswith("Xml")), None)
            if uid_el is None or xml_el is None or not xml_el.text:
                continue
            uid = uid_el.text
            inner = ET.fromstring(f"<root>{xml_el.text}</root>")
            for pfn, (matched_uid, prev_digest) in list(matches.items()):
                if uid != matched_uid:
                    continue
                for f in inner.findall(".//File"):
                    if f.attrib.get("FileName", "").lower().endswith((".appx", ".msix")) and f.attrib.get("DigestAlgorithm", "").upper() == "SHA256":
                        matches[pfn] = (uid, f.attrib["Digest"])
                        break

    for pfn in SUPPORTED_PFNS:
        if pfn in matches and matches[pfn][0] in id_to_identity:
            uid, digest_b64 = matches[pfn]
            update_id, rev = id_to_identity[uid]
            return pfn, update_id, rev, digest_b64
    raise RuntimeError(f"none of {SUPPORTED_PFNS} found in Microsoft FE3 catalog")


def _is_official_delivery_url(url: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    return parts.scheme in ("http", "https") and host.endswith(".delivery.mp.microsoft.com")


class _DeliveryRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Ensure every redirect during package download stays on official Microsoft Delivery hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not _is_official_delivery_url(resolved):
            raise RuntimeError(f"refusing redirect to non-Microsoft host: {resolved}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _get_download_url(update_id: str, rev: str, ctx: ssl.SSLContext) -> str:
    created, expires = _ts_window()
    xml = f"""<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Header>
    <a:Action s:mustUnderstand="1">http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetExtendedUpdateInfo2</a:Action>
    <a:MessageID>urn:uuid:33333333-3333-3333-3333-333333333333</a:MessageID>
    <a:To s:mustUnderstand="1">{FE3_SECURED}</a:To>
    <o:Security s:mustUnderstand="1" xmlns:o="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
      <Timestamp xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
        <Created>{created}</Created><Expires>{expires}</Expires>
      </Timestamp>
      <wuws:WindowsUpdateTicketsToken wsu:id="ClientMSA" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wuws="http://schemas.microsoft.com/msus/2014/10/WindowsUpdateAuthorization">
        <TicketType Name="MSA" Version="1.0" Policy="MBI_SSL"><user/></TicketType>
      </wuws:WindowsUpdateTicketsToken>
    </o:Security>
  </s:Header>
  <s:Body>
    <GetExtendedUpdateInfo2 xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">
      <updateIDs>
        <UpdateIdentity><UpdateID>{update_id}</UpdateID><RevisionNumber>{rev}</RevisionNumber></UpdateIdentity>
      </updateIDs>
      <infoTypes><XmlUpdateFragmentType>FileUrl</XmlUpdateFragmentType></infoTypes>
      <deviceAttributes>E:BranchReadinessLevel=CBB&amp;FlightRing=Retail&amp;OSArchitecture=AMD64&amp;OSVersion=10.0.22621.1&amp;DeviceFamily=Windows.Desktop</deviceAttributes>
    </GetExtendedUpdateInfo2>
  </s:Body>
</s:Envelope>"""
    resp = _soap_post(FE3_SECURED, xml, ctx)
    root = ET.fromstring(resp)
    urls = []
    for elem in root.iter():
        if elem.tag.endswith("Url") and elem.text:
            if _is_official_delivery_url(elem.text):
                urls.append(elem.text)
    if not urls:
        raise RuntimeError("no official *.delivery.mp.microsoft.com URL returned")
    # Prefer HTTPS if offered, then tlu.dl.delivery.mp.microsoft.com. Note: Microsoft's
    # Delivery Optimization CDN typically returns HTTP URLs for .appx payloads because
    # integrity is enforced end-to-end via PINNED_PACKAGE_SHA256 below before extraction.
    for u in urls:
        if u.startswith("https://") and "tlu.dl.delivery.mp.microsoft.com" in u:
            return u
    for u in urls:
        if u.startswith("https://"):
            return u
    for u in urls:
        if "tlu.dl.delivery.mp.microsoft.com" in u:
            return u
    return urls[0]


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: fetch_icloud_msstore.py <output_dir>", file=sys.stderr)
        return 2
    out_dir = pathlib.Path(sys.argv[1]).expanduser().resolve()

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = pathlib.Path(tmp)
        ctx = _build_fe3_ssl_context(tmp_dir)
        cookie = _get_cookie(ctx)
        pfn, update_id, rev, digest_b64 = _sync_updates(cookie, ctx)
        expected_hex = PINNED_PACKAGE_SHA256.get(pfn, "")
        if not expected_hex:
            raise RuntimeError(f"refusing to download unpinned package {pfn}")
        if digest_b64:
            fe3_hex = base64.b64decode(digest_b64).hex()
            if fe3_hex != expected_hex:
                raise RuntimeError(
                    f"FE3 digest for {pfn} does not match pinned digest ({fe3_hex})"
                )

        dl_url = _get_download_url(update_id, rev, ctx)
        print(f"Fetching {pfn} from Microsoft Delivery Optimization...")
        pkg_path = tmp_dir / f"{pfn}.appx"
        h = hashlib.sha256()
        total = 0
        dl_ctx = ssl.create_default_context()
        dl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        opener = urllib.request.build_opener(
            _DeliveryRedirectHandler(),
            urllib.request.HTTPSHandler(context=dl_ctx),
        )
        with opener.open(dl_url, timeout=180) as r, pkg_path.open("wb") as fp:
            while True:
                chunk = r.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_APPX_BYTES:
                    raise RuntimeError("downloaded iCloud package exceeds safety limit")
                fp.write(chunk)
                h.update(chunk)
        got_hex = h.hexdigest()
        if got_hex != expected_hex:
            raise RuntimeError(f"SHA-256 mismatch: expected {expected_hex}, got {got_hex}")
        print(f"Verified {total / (1024 * 1024):.1f} MiB (SHA-256={got_hex})")

        out_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(out_dir, 0o700)
        extracted_files = 0
        extracted_bytes = 0
        with zipfile.ZipFile(pkg_path) as zf:
            for info in zf.infolist():
                norm = pathlib.PurePosixPath(info.filename)
                if norm.is_absolute() or ".." in norm.parts:
                    raise RuntimeError(f"unsafe zip path: {info.filename}")
                if not norm.parts or norm.parts[0] != "iCloud" or info.is_dir():
                    continue
                if info.file_size > MAX_EXTRACT_BYTES or extracted_bytes + info.file_size > MAX_EXTRACT_BYTES:
                    raise RuntimeError("extracted iCloud archive exceeds safety size cap")
                rel = pathlib.Path(*norm.parts[1:])
                dest = (out_dir / rel).resolve()
                if out_dir not in dest.parents:
                    raise RuntimeError(f"escape path: {dest}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, dest.open("wb") as dst:
                    while True:
                        buf = src.read(256 * 1024)
                        if not buf:
                            break
                        extracted_bytes += len(buf)
                        if extracted_bytes > MAX_EXTRACT_BYTES:
                            raise RuntimeError("extracted iCloud bytes exceed safety cap")
                        dst.write(buf)
                extracted_files += 1

    for req_dll in ("CoreFoundation.dll", "AOSKit.dll", "CoreADI64.dll"):
        if not (out_dir / req_dll).is_file():
            raise RuntimeError(f"missing expected DLL after extraction: {req_dll}")
    print(f"Extracted {extracted_files} verified iCloud files into {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
