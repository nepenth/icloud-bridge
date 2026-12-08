"""Octagon join + keychain sync orchestration: ensure_peer_identity -> fetch_changes ->
join(voucher) -> sync_keychain -> decrypt_to_vault. See RESEARCH.md (Stages 4-5)."""

from __future__ import annotations

import dataclasses
import logging
import time

from . import keys as ok
from ..vault import store as vault
from ..escrow import bottle as escrow, srp as escrow_srp
from ..transport import ckks, cloudkit
from ..keychain import pipeline
from ..proto import cuttlefish as cf
from ..proto.codec import decode_fields, first, first_str
from ..bookmarks import client as bookmarks_client, store as bookmarks_store, writer as bookmarks_writer
from ..errors import AppleError
from ..sharing import groups as sharing
from ..vault.host import CredentialStore

log = logging.getLogger(__name__)


# Prevailing builtin Octagon policy version<->hash, declared in our stableInfo; Cuttlefish validates
# them. If Apple bumps the version, refresh via fetchPolicyDocuments.
FROZEN_POLICY_VERSION = 5
FROZEN_POLICY_HASH = "SHA256:O/ECQlWhvNlLmlDNh2+nal/yekUC87bXpV3k+6kznSo="
FLEXIBLE_POLICY_VERSION = 20
FLEXIBLE_POLICY_HASH = "SHA256:OIzjC3WyLGrM8GAd/EyIfVzTJdYmcGoKPFdQeWeRZTY="

PEER_MODEL_ID = "MacBookPro18,3"
PEER_OS_VERSION = "macOS 13.4.1 (22F8)"

_MAX_REASONABLE_CLOCK = 1 << 40
_REQUIRED_SYNC_ZONES = frozenset({"Passwords", "Manatee"})


def is_joined(record: dict) -> bool:
    oct_state = record.get("octagon") or {}
    return bool(oct_state.get("joined") or oct_state.get("sponsor"))


def ensure_peer_identity(record: dict, device, *, clock: int = 1) -> dict:
    """Generate (once) and persist the Octagon self-peer into the session `record`."""
    oct_state = record.get("octagon")
    if oct_state and oct_state.get("peer_id"):
        return oct_state

    keys = ok.PeerKeySet.generate()
    machine_id = getattr(device, "device_id", "") or record.get("dsid_numeric", "")
    serial = getattr(device, "serial", "") or "0000000000"
    model = PEER_MODEL_ID

    perm = ok.build_permanent_info(keys, machine_id=str(machine_id), model_id=model,
                                   epoch=1, creation_time=int(time.time()))
    stable = ok.build_stable_info(
        keys, clock=clock,
        frozen_policy_version=FROZEN_POLICY_VERSION, frozen_policy_hash=FROZEN_POLICY_HASH,
        flexible_policy_version=FLEXIBLE_POLICY_VERSION, flexible_policy_hash=FLEXIBLE_POLICY_HASH,
        device_name="", serial_number=str(serial), os_version=PEER_OS_VERSION,
        user_controllable_views=ok.UCV_FOLLOWING)
    dynamic = ok.build_dynamic_info(keys, clock=clock, included_peer_ids=[perm.peer_id])

    oct_state = {
        "peer_id": perm.peer_id,
        "keys": keys.to_storage(),
        "permanent": {"data": perm.data.hex(), "sig": perm.sig.hex()},
        "stable": stable.to_storage(),
        "dynamic": dynamic.to_storage(),
        "created_at": int(time.time()),
    }
    record["octagon"] = oct_state
    return oct_state


def load_peer_keys(oct_state: dict) -> ok.PeerKeySet:
    return ok.PeerKeySet.from_storage(oct_state["keys"])


def trust_from_changes(changes: dict, sponsor_peer_id: str,
                       *, sponsor_signing_spki: bytes | None = None
                       ) -> tuple[list[str], int, int]:
    """From a fetchChanges result, derive (sponsor's included peerIDs, next stable clock,
    next dynamic clock) for building our joining peer.

    When `sponsor_signing_spki` is supplied (the live escrow-join path), every peer clock and the
    sponsor's dynamicInfo MUST pass P-384 ECDSA verification; any failure on the sponsor aborts.
    """
    strict = sponsor_signing_spki is not None
    stable_clocks = [0]
    sponsor_includeds: list[str] = []
    sponsor_dyn_clock = 0
    sponsor_verified = False

    for p in changes.get("peers", []):
        peer_hash = p.get("hash") or ""
        is_sponsor = peer_hash == sponsor_peer_id
        signing_spki: bytes | None = None

        perm = p.get("permanent_info")
        if perm is not None:
            signing_spki = ok.verify_permanent_info(peer_hash, perm.info, perm.sig)
            if signing_spki is None:
                if is_sponsor and strict:
                    raise OctagonError("sponsor permanent_info failed signature verification")
                log.warning("skipping peer with invalid permanent_info signature")
                continue

        if is_sponsor and sponsor_signing_spki is not None:
            if signing_spki is not None and signing_spki != sponsor_signing_spki:
                raise OctagonError("sponsor permanent_info signing key mismatch in fetchChanges")
            signing_spki = sponsor_signing_spki

        si = p.get("stable_info")
        if si is not None:
            if signing_spki is not None:
                if not ok.verify_signed_blob(signing_spki, ok.STABLE_INFO_SIG_TYPE, si.info, si.sig):
                    if is_sponsor:
                        raise OctagonError("sponsor stable_info failed signature verification")
                    continue
            elif strict:
                continue  # ignore unverified peer clocks during live join
            try:
                clk = int(ok.parse_stable_info_data(si.info).get("clock", 0))
            except (ValueError, UnicodeDecodeError):
                continue
            if 0 <= clk <= _MAX_REASONABLE_CLOCK:
                stable_clocks.append(clk)

        if is_sponsor and p.get("dynamic_info") is not None:
            di_blob = p["dynamic_info"]
            if signing_spki is not None:
                if not ok.verify_signed_blob(signing_spki, ok.DYNAMIC_INFO_SIG_TYPE,
                                             di_blob.info, di_blob.sig):
                    raise OctagonError("sponsor dynamic_info failed signature verification")
                sponsor_verified = True
            elif strict:
                raise OctagonError("cannot verify sponsor dynamic_info without signing key")
            di = ok.parse_dynamic_info_data(di_blob.info)
            dyn_clk = int(di.get("clock", 0))
            if not (0 <= dyn_clk <= _MAX_REASONABLE_CLOCK):
                raise OctagonError("sponsor dynamic_info clock out of bounds")
            sponsor_includeds = di.get("included", [])
            sponsor_dyn_clock = dyn_clk

    if strict and not sponsor_verified:
        raise OctagonError("sponsor peer missing or unverified in fetchChanges")
    return sponsor_includeds, max(stable_clocks) + 1, sponsor_dyn_clock + 1


def build_join_peer(oct_state: dict, keys: ok.PeerKeySet, voucher: cf.SignedBlob,
                    included_peer_ids: list[str], stable_clock: int, dynamic_clock: int,
                    serial: str) -> bytes:
    """Regenerate + re-sign stableInfo (prevailing policy) and dynamicInfo (sponsor's trusted
    peers + self), then encode the CuttlefishPeer for joinWithVoucher."""
    our_peer_id = oct_state["peer_id"]
    stable = ok.build_stable_info(
        keys, clock=stable_clock,
        frozen_policy_version=FROZEN_POLICY_VERSION, frozen_policy_hash=FROZEN_POLICY_HASH,
        flexible_policy_version=FLEXIBLE_POLICY_VERSION, flexible_policy_hash=FLEXIBLE_POLICY_HASH,
        device_name="", serial_number=str(serial), os_version=PEER_OS_VERSION,
        user_controllable_views=ok.UCV_FOLLOWING)
    includeds = list(dict.fromkeys(list(included_peer_ids) + [our_peer_id]))  # +self, dedup, order
    dynamic = ok.build_dynamic_info(keys, clock=dynamic_clock, included_peer_ids=includeds)
    return cf.encode_cuttlefish_peer(
        our_peer_id,
        cf.SignedBlob(bytes.fromhex(oct_state["permanent"]["data"]),
                      bytes.fromhex(oct_state["permanent"]["sig"])),
        cf.SignedBlob(stable.data, stable.sig),
        cf.SignedBlob(dynamic.data, dynamic.sig),
        voucher=voucher)


def decrypt_to_vault(records_by_type: dict, oct_state: dict, tlks: dict | None = None,
                     shared=None, bookmarks_cb=None) -> int:
    """Decrypt CKKS records and any best-effort shared groups & Safari bookmarks into local caches."""
    keys = load_peer_keys(oct_state)
    items = pipeline.decrypt_all(records_by_type, oct_state["peer_id"],
                                 keys.encryption.private_key, tlks)
    creds = CredentialStore.from_items(items).all()
    if shared is not None:
        try:
            groups = shared(items)
        except (AppleError, ValueError, IndexError, RecursionError, OverflowError, UnicodeDecodeError) as e:
            log.warning("shared password groups skipped: %s", type(e).__name__)
            groups = []
        for g in groups:
            creds += [dataclasses.replace(c, group=g["name"] or g["id"])
                      for c in CredentialStore.from_items(g["items"]).all()]
    store = CredentialStore(creds)
    vault.save_vault(store)
    if bookmarks_cb is not None:
        try:
            nodes = bookmarks_cb(items)
            bookmarks_store.save_bookmarks(nodes)
        except (AppleError, ValueError, IndexError, RecursionError, OverflowError, UnicodeDecodeError) as e:
            log.warning("Safari bookmarks sync skipped: %s", type(e).__name__)
    return len(store)


class OctagonError(AppleError):
    pass


def parse_viable_bottles(raw: bytes) -> list[dict]:
    """-> [{id, otbottle bytes}]."""
    out = []
    for ed in decode_fields(raw).get(1, []):
        edf = decode_fields(ed)
        bottle_msg = first(edf, 2)
        otbottle = first(decode_fields(bottle_msg), 2) if bottle_msg is not None else None
        out.append({"id": first_str(edf, 1), "otbottle": otbottle})
    return out


class OctagonClient:
    """Drives the live join + sync from a logged-in session. Each method makes live CloudKit
    calls and raises `cloudkit.CloudKitError`/`OctagonError` on failure."""

    def __init__(self, record: dict, device, anisette):
        self.record = record
        self.device = device
        self.anisette = anisette
        mme = record.get("mme") or {}
        tokens = mme.get("tokens") or {}
        self.ck_token = tokens.get("cloudKitToken")
        self.mme_dsid = str(mme.get("dsid") or record.get("dsid_numeric") or "")
        self.mme_token = mme.get("mmeAuthToken")
        self.adsid = record.get("dsid") or ""   # the GUID adsid (escrow key derivation)
        if not self.ck_token:
            raise OctagonError("no cloudKitToken in session - run `icp login` first")
        self.user_id = mme.get("cloudKitUserId")
        if not self.user_id:
            if not self.mme_token:
                raise OctagonError("no mmeAuthToken in session - run `icp login`")
            self.user_id = cloudkit.ck_app_init(
                cloudkit.CUTTLEFISH_CONTAINER, cloudkit.CUTTLEFISH_BUNDLE,
                self.mme_dsid, self.mme_token, anisette)
            mme["cloudKitUserId"] = self.user_id
            record["mme"] = mme
        dev = cloudkit.DeviceConfig(
            device_uuid=getattr(device, "device_id", ""),
            serial=getattr(device, "serial", "") or "0000000000",
            name=getattr(device, "name", "") or "Mac")
        self.transport = cloudkit.CloudKitTransport(self.ck_token, self.user_id, dev, anisette)

    _MAX_FETCH_CHANGES_PAGES = 64

    def fetch_changes(self, sync_token: str | None = None) -> dict:
        token = sync_token
        peers_by_hash: dict[str, dict] = {}
        more = False
        for _ in range(self._MAX_FETCH_CHANGES_PAGES):
            result = self.transport.invoke("fetchChanges", cf.encode_fetch_changes_request(token))
            page = cf.parse_fetch_changes_response(result.serialized_result)
            for p in page.get("peers", []):
                h = p.get("hash") or ""
                if h:
                    peers_by_hash[h] = p
            next_token = page.get("sync_token")
            more = bool(page.get("more"))
            if next_token:
                if next_token == token:
                    more = False
                    break
                token = next_token
            if not more or not next_token:
                break
        return {"sync_token": token, "peers": list(peers_by_hash.values()), "more": more}

    def fetch_viable_bottles(self) -> list[dict]:
        result = self.transport.invoke(
            "fetchViableBottles", escrow_srp.encode_fetch_viable_bottles_request())
        return parse_viable_bottles(result.serialized_result)

    def list_recoverable_bottles(self, escrow_host: str, email: str, pet: str,
                                 *, warn=None) -> list[dict]:
        """Correlate the viable bottles (those carrying a decryptable OTBottle)
        with escrowproxy GETRECORDS metadata that names each backed-up device."""
        bottles = [b for b in self.fetch_viable_bottles() if b.get("otbottle")]
        meta_by_label: dict[str, dict] = {}
        try:
            recovery = escrow_srp.EscrowRecovery(escrow_host, email, pet, self.anisette)
            for rec in recovery.list_records():
                meta_by_label[rec["label"]] = rec.get("meta") or {}
        except Exception as e:               # noqa: BLE001 - metadata is best-effort, don't gate a join on it
            if warn:
                warn(f"GETRECORDS device metadata unavailable: {e}")
        out = [{"id": b["id"], "otbottle": b["otbottle"], "meta": meta_by_label.get(b["id"], {})}
               for b in bottles]
        return out

    def sync_keychain(self, zones=ckks.KEYCHAIN_ZONES) -> dict:
        """Fetch every keychain zone's records (live) and group them by CKKS type.
        Optional/unused zones are skipped on CloudKitError, but failure on a critical zone
        (Passwords) raises so an existing vault is never overwritten with a partial snapshot."""
        grouped: dict[str, list] = {}
        for zone in zones:
            zid = ckks.record_zone_identifier(zone, self.user_id)
            continuation = None
            try:
                while True:
                    raw = self.transport.fetch_records(
                        ckks.build_retrieve_changes_request(zid, continuation))
                    page = ckks.parse_retrieve_changes_response(raw)
                    for r in page["records"]:
                        grouped.setdefault(r.type, []).append(r)
                    continuation = page.get("continuation_token")
                    if page.get("status") != 1 or not continuation:
                        break
            except cloudkit.CloudKitError:
                if zone in _REQUIRED_SYNC_ZONES:
                    raise
                continue
        return grouped

    def _recover_sponsor(self, escrow_host: str, email: str, pet: str, passcode: bytes,
                         chosen: dict | None = None, *, confirm_irreversible: bool):
        if chosen is None:
            bottles = self.fetch_viable_bottles()
            chosen = next((b for b in bottles if b.get("otbottle")), None)
        if not chosen or not chosen.get("otbottle"):
            raise OctagonError("no viable escrow bottle found for this account")

        recovery = escrow_srp.EscrowRecovery(escrow_host, email, pet, self.anisette)
        entropy = recovery.try_recover_escrow(
            chosen["id"], passcode, confirm_irreversible=confirm_irreversible)

        otbottle = escrow.OTBottle.parse(chosen["otbottle"])
        identity = escrow.recover_identity(otbottle, entropy, self.adsid)
        self.record["octagon"]["sponsor"] = {
            "peer_id": identity.peer_id,
            "encryption_priv_x963": identity.encryption_key.private_x963().hex(),
        }
        return identity

    def join_via_escrow(self, escrow_host: str, email: str, pet: str, passcode: bytes,
                        chosen: dict | None = None, *, confirm_irreversible: bool = False) -> str:
        identity = self._recover_sponsor(escrow_host, email, pet, passcode, chosen,
                                         confirm_irreversible=confirm_irreversible)

        oct_state = self.record["octagon"]
        voucher = identity.make_voucher(oct_state["peer_id"])

        changes = self.fetch_changes()
        includeds, stable_clock, dyn_clock = trust_from_changes(
            changes, identity.peer_id,
            sponsor_signing_spki=identity.signing_key.public_spki(),
        )
        if not includeds:
            raise OctagonError("verified sponsor dynamic_info has no included peers")
        serial = getattr(self.device, "serial", "") or "0000000000"
        peer = build_join_peer(oct_state, load_peer_keys(oct_state), voucher,
                               includeds, stable_clock, dyn_clock, serial)
        req = cf.encode_join_with_voucher_request(peer, restore_point=changes.get("sync_token"))
        self.transport.invoke("joinWithVoucher", req)   # raises on failure
        self.record["octagon"]["joined"] = True
        return identity.peer_id

    def _fetch_recoverable_for(self, for_peer_id, enc_private_key):
        result = self.transport.invoke(
            "fetchRecoverableTLKShares", cf.encode_fetch_recoverable_tlkshares_request(for_peer_id))
        parsed = cf.parse_recoverable_tlkshares_response(result.serialized_result)
        share_records = [ckks.parse_record(r) for r in parsed["share_records"]]
        view_synckeys = [ckks.parse_record(r) for r in parsed["synckey_records"]]
        tlks = pipeline.unwrap_tlkshares(share_records, for_peer_id, enc_private_key)
        return tlks, view_synckeys

    def fetch_recoverable_tlks(self) -> tuple[dict, list]:
        oct_state = self.record["octagon"]
        keys = load_peer_keys(oct_state)
        tlks, view_synckeys = self._fetch_recoverable_for(
            oct_state["peer_id"], keys.encryption.private_key)

        sponsor = oct_state.get("sponsor")
        if sponsor:
            sp_key = ok.load_peer_key_x963(bytes.fromhex(sponsor["encryption_priv_x963"]))
            sp_tlks, sp_synckeys = self._fetch_recoverable_for(
                sponsor["peer_id"], sp_key.private_key)
            tlks = {**tlks, **sp_tlks}
            view_synckeys = view_synckeys + sp_synckeys
        return tlks, view_synckeys

    def sync_and_decrypt(self) -> int:
        tlks, view_synckeys = self.fetch_recoverable_tlks()
        records = self.sync_keychain()
        records.setdefault("synckey", []).extend(view_synckeys)
        return decrypt_to_vault(
            records,
            self.record["octagon"],
            tlks,
            shared=lambda items: sharing.fetch_groups(self.record, self.device, self.anisette, items),
            bookmarks_cb=lambda items: bookmarks_client.fetch_bookmarks(
                self.record, self.device, self.anisette, items
            ),
        )

    def sync_bookmarks(self) -> int:
        """Read-only sync of Safari CloudKit Bookmarks using PCS keys from ProtectedCloudStorage."""
        tlks, view_synckeys = self.fetch_recoverable_tlks()
        records = self.sync_keychain(zones=("ProtectedCloudStorage", "Manatee"))
        records.setdefault("synckey", []).extend(view_synckeys)
        oct_state = self.record["octagon"]
        keys = load_peer_keys(oct_state)
        items = pipeline.decrypt_all(records, oct_state["peer_id"],
                                     keys.encryption.private_key, tlks)
        nodes = bookmarks_client.fetch_bookmarks(self.record, self.device, self.anisette, items)
        bookmarks_store.save_bookmarks(nodes)
        return sum(1 for n in nodes if n.kind == "bookmark")

    def apply_bookmark_ops(self, ops: list[dict], *, allow_bulk_delete: bool = False) -> dict:
        """Apply validated Safari CloudKit bookmark write operations and refresh bookmarks.enc."""
        tlks, view_synckeys = self.fetch_recoverable_tlks()
        records = self.sync_keychain(zones=("ProtectedCloudStorage", "Manatee"))
        records.setdefault("synckey", []).extend(view_synckeys)
        oct_state = self.record["octagon"]
        keys = load_peer_keys(oct_state)
        items = pipeline.decrypt_all(records, oct_state["peer_id"],
                                     keys.encryption.private_key, tlks)
        w = bookmarks_writer.SafariBookmarkWriter.open_live(
            self.record, self.device, self.anisette, items
        )
        outcome = w.apply_operations(ops, allow_bulk_delete=allow_bulk_delete)
        # Re-fetch authoritative snapshot so local bookmarks.enc reflects every applied change.
        nodes = bookmarks_client.fetch_bookmarks(self.record, self.device, self.anisette, items)
        bookmarks_store.save_bookmarks(nodes)
        outcome["safari_bookmark_count"] = sum(1 for n in nodes if n.kind == "bookmark")
        return outcome
