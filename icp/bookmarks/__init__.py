"""Safari CloudKit Bookmarks client, CloudKit writer, 3-way sync engine, and encrypted cache."""

from .client import (
    TOP_BOOKMARK_ID,
    BookmarkError,
    BookmarkNode,
    build_tree,
    fetch_bookmarks,
    is_safe_bookmark_url,
    search_bookmarks,
)
from .store import load_bookmarks, load_bookmarks_with_meta, save_bookmarks
from .sync import (
    VALID_CONFLICT_POLICIES,
    VALID_READING_LIST_MODES,
    default_sync_state,
    flatten_chrome_tree,
    flatten_safari_bookmarks,
    load_sync_state,
    normalize_url,
    plan_incremental_sync,
    plan_initial_reconciliation,
    save_chrome_backup,
    save_sync_state,
)
from .writer import (
    MAX_OPS_PER_BATCH,
    MAX_UNCONFIRMED_DELETES,
    PROTECTED_RECORD_IDS,
    SafariBookmarkWriter,
    compute_identity_hash,
)

__all__ = [
    "MAX_OPS_PER_BATCH",
    "MAX_UNCONFIRMED_DELETES",
    "PROTECTED_RECORD_IDS",
    "SafariBookmarkWriter",
    "TOP_BOOKMARK_ID",
    "VALID_CONFLICT_POLICIES",
    "VALID_READING_LIST_MODES",
    "BookmarkError",
    "BookmarkNode",
    "build_tree",
    "compute_identity_hash",
    "default_sync_state",
    "fetch_bookmarks",
    "flatten_chrome_tree",
    "flatten_safari_bookmarks",
    "is_safe_bookmark_url",
    "load_bookmarks",
    "load_bookmarks_with_meta",
    "load_sync_state",
    "normalize_url",
    "plan_incremental_sync",
    "plan_initial_reconciliation",
    "save_bookmarks",
    "save_chrome_backup",
    "save_sync_state",
    "search_bookmarks",
]
