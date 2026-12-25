from __future__ import annotations

import hashlib
import os

import pytest

from pdx_local_ai.validation import (
    ContractError,
    validate_citation_against_block,
    validate_relative_path,
    validate_source_root_path,
)


def test_astral_code_point_offsets_are_not_utf16_units():
    text = "A😀B"
    quote = "😀"
    citation = {
        "block_instance_id": "block",
        "projection_id": "projection",
        "quote_start": 1,
        "quote_end": 2,
        "quote_normalization": "unicode_nfc_codepoint_v1",
        "quoted_text_sha256": hashlib.sha256(quote.encode("utf-8")).hexdigest(),
    }
    assert validate_citation_against_block(
        citation, {"block_instance_id": "block", "projection_id": "projection", "text": text}
    ) == quote


def test_unpaired_surrogate_fails_closed():
    citation = {
        "block_instance_id": "block",
        "projection_id": "projection",
        "quote_start": 0,
        "quote_end": 1,
        "quote_normalization": "unicode_nfc_codepoint_v1",
        "quoted_text_sha256": "0" * 64,
    }
    with pytest.raises(ContractError, match="surrogate"):
        validate_citation_against_block(
            citation,
            {"block_instance_id": "block", "projection_id": "projection", "text": "\ud800"},
        )


def test_native_source_root_and_relative_path_rules(tmp_path):
    root = tmp_path / "Documents 測試"
    root.mkdir()
    validate_source_root_path(str(root.resolve()))
    if os.name == "nt":
        validate_relative_path("nested folder\\hello.txt")
        with pytest.raises(ContractError):
            validate_source_root_path("/tmp/Documents")
        with pytest.raises(ContractError):
            validate_relative_path("nested\\..\\hello.txt")
        with pytest.raises(ContractError):
            validate_relative_path("hello.txt:stream")
    else:
        validate_relative_path("nested folder/hello.txt")
        with pytest.raises(ContractError):
            validate_source_root_path("C:\\Documents")
        with pytest.raises(ContractError):
            validate_source_root_path(str(root.resolve()) + "/../Documents 測試")
        with pytest.raises(ContractError):
            validate_relative_path("nested/../hello.txt")
        with pytest.raises(ContractError):
            validate_relative_path("/tmp/hello.txt")
    with pytest.raises(ContractError):
        validate_source_root_path("Documents")
    with pytest.raises(ContractError):
        validate_source_root_path(str(root.resolve()) + "\x00")
