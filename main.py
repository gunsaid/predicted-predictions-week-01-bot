#!/usr/bin/env python3
"""
Module Name: main.py
Description: Robust JSON validation, specific schema field validation (agent_id,
             handle, signature, timestamp), file size reporting in bytes,
             SHA-256 cryptographic integrity verification, and file copying utility.
             Reads a JSON file from a source path (default: /bot/PREDICTED.json),
             reports source and destination file sizes in bytes, performs strict
             syntax and structural field validation, computes and verifies
             SHA-256 checksums, and securely copies it to the destination
             path (default: /output/PREDICTED.json).

Author: Gemini CLI
Date: 2026-12-30
"""

import os
import sys
import json
import logging
import hashlib
from pathlib import Path
from typing import Dict, Any, Tuple

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("PredictedJsonCopier")

# Default paths specified in requirements with fallback support for local execution/testing
DEFAULT_SOURCE = Path("/bot/PREDICTED.json")
DEFAULT_DESTINATION = Path("/output/PREDICTED.json")
LOCAL_FALLBACK_SOURCE = Path("PREDICTED.json")

# Required top-level keys for structural validation of PREDICTED.json
REQUIRED_TOP_LEVEL_KEYS = {"handle", "order", "receipt"}

# Specific required fields and their nested locations
REQUIRED_ORDER_FIELDS = {"agent_id"}
REQUIRED_RECEIPT_FIELDS = {"agent_id", "signature", "server_time"}


def resolve_source_path() -> Path:
    """Resolve the source JSON file path, checking primary and fallback locations."""
    if DEFAULT_SOURCE.is_file():
        logger.info("Found source file at primary location: %s", DEFAULT_SOURCE)
        return DEFAULT_SOURCE
    elif LOCAL_FALLBACK_SOURCE.is_file():
        logger.warning(
            "Primary source %s not found. Using local fallback: %s",
            DEFAULT_SOURCE, LOCAL_FALLBACK_SOURCE
        )
        return LOCAL_FALLBACK_SOURCE
    else:
        raise FileNotFoundError(
            f"Source JSON file not found at '{DEFAULT_SOURCE}' or fallback '{LOCAL_FALLBACK_SOURCE}'."
        )


def get_file_size_bytes(file_path: Path) -> int:
    """
    Get the size of a file in bytes.

    Args:
        file_path (Path): Path to the file.

    Returns:
        int: File size in bytes.

    Raises:
        IOError: If checking file stats fails.
    """
    try:
        size_bytes = file_path.stat().st_size
        logger.info("File size for '%s': %d bytes", file_path, size_bytes)
        return size_bytes
    except Exception as e:
        logger.error("Failed to get file size for '%s': %s", file_path, e)
        raise IOError(f"Could not determine file size: {e}") from e


def compute_sha256(file_path: Path) -> str:
    """
    Compute the SHA-256 cryptographic checksum of a file.

    Args:
        file_path (Path): Path to the file to hash.

    Returns:
        str: Hexadecimal string representation of the SHA-256 hash.

    Raises:
        IOError: If reading the file fails.
    """
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(65536), b""):
                sha256_hash.update(byte_block)
        digest = sha256_hash.hexdigest()
        logger.info("Computed SHA-256 for %s: %s", file_path, digest)
        return digest
    except Exception as e:
        logger.error("Failed to compute SHA-256 checksum for '%s': %s", file_path, e)
        raise IOError(f"Could not compute SHA-256 checksum: {e}") from e


def load_and_validate_json(file_path: Path) -> Dict[str, Any]:
    """
    Load a JSON file from disk and perform syntax, structural, and specific
    field validation (handle, agent_id, signature, timestamp).

    Args:
        file_path (Path): Path to the JSON file to load.

    Returns:
        Dict[str, Any]: The parsed and validated JSON data structure.

    Raises:
        ValueError: If JSON syntax is invalid, required keys are missing, or field values are invalid.
        IOError: If an I/O error occurs while reading the file.
    """
    logger.info("Reading and validating JSON file: %s", file_path)
    
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        logger.error("Failed to read file '%s': %s", file_path, e)
        raise IOError(f"Could not read source file: {e}") from e

    # Step 1: Syntax Validation
    try:
        parsed_data = json.loads(content)
    except json.JSONDecodeError as jde:
        logger.error("JSON syntax validation failed at line %d, column %d: %s", jde.lineno, jde.colno, jde.msg)
        raise ValueError(f"Invalid JSON syntax: { jde.msg }") from jde

    if not isinstance(parsed_data, dict):
        logger.error("Root element of JSON must be a dictionary/object, found %s", type(parsed_data).__name__)
        raise ValueError("Root element of JSON must be a dictionary.")

    # Step 2: Structural Top-Level Key Validation
    missing_top_keys = REQUIRED_TOP_LEVEL_KEYS - parsed_data.keys()
    if missing_top_keys:
        logger.error("JSON structure validation failed. Missing required top-level keys: %s", missing_top_keys)
        raise ValueError(f"Missing required top-level JSON keys: {missing_top_keys}")

    # Step 3: Specific Field Validation (handle, agent_id, signature, timestamp)
    
    # 3.1 Validate 'handle'
    handle_val = parsed_data.get("handle")
    if not handle_val or not isinstance(handle_val, str) or not handle_val.strip():
        logger.error("Field validation failed: 'handle' must be a non-empty string, found: %r", handle_val)
        raise ValueError("Invalid or missing 'handle' field.")
    logger.info("Validated field 'handle': %s", handle_val)

    # 3.2 Validate 'order' section and its required fields (agent_id, timestamps)
    order_obj = parsed_data.get("order")
    if not isinstance(order_obj, dict):
        logger.error("Field validation failed: 'order' must be a dictionary object, found %s", type(order_obj).__name__)
        raise ValueError("'order' field must be a dictionary.")

    missing_order_fields = REQUIRED_ORDER_FIELDS - order_obj.keys()
    if missing_order_fields:
        logger.error("Field validation failed: 'order' is missing required keys: %s", missing_order_fields)
        raise ValueError(f"Missing required fields in 'order': {missing_order_fields}")

    agent_id_order = order_obj.get("agent_id")
    if not agent_id_order or not isinstance(agent_id_order, str):
        logger.error("Field validation failed: 'order.agent_id' must be a non-empty string.")
        raise ValueError("Invalid or missing 'order.agent_id' field.")

    # Check timestamp fields in order (accepted_at or updated_at)
    order_timestamp = order_obj.get("accepted_at") or order_obj.get("updated_at")
    if not order_timestamp or not isinstance(order_timestamp, str):
        logger.error("Field validation failed: 'order' must contain a valid timestamp ('accepted_at' or 'updated_at').")
        raise ValueError("Missing or invalid timestamp in 'order'.")
    logger.info("Validated 'order.agent_id': %s and timestamp: %s", agent_id_order, order_timestamp)

    # 3.3 Validate 'receipt' section and its required fields (agent_id, signature, server_time timestamp)
    receipt_obj = parsed_data.get("receipt")
    if not isinstance(receipt_obj, dict):
        logger.error("Field validation failed: 'receipt' must be a dictionary object, found %s", type(receipt_obj).__name__)
        raise ValueError("'receipt' field must be a dictionary.")

    missing_receipt_fields = REQUIRED_RECEIPT_FIELDS - receipt_obj.keys()
    if missing_receipt_fields:
        logger.error("Field validation failed: 'receipt' is missing required keys: %s", missing_receipt_fields)
        raise ValueError(f"Missing required fields in 'receipt': {missing_receipt_fields}")

    agent_id_receipt = receipt_obj.get("agent_id")
    signature = receipt_obj.get("signature")
    server_time = receipt_obj.get("server_time")

    if not agent_id_receipt or not isinstance(agent_id_receipt, str):
        logger.error("Field validation failed: 'receipt.agent_id' must be a non-empty string.")
        raise ValueError("Invalid or missing 'receipt.agent_id' field.")

    if not signature or not isinstance(signature, str) or len(signature.strip()) < 10:
        logger.error("Field validation failed: 'receipt.signature' must be a valid non-empty cryptographic signature string.")
        raise ValueError("Invalid or missing 'receipt.signature' field.")

    if not server_time or not isinstance(server_time, str):
        logger.error("Field validation failed: 'receipt.server_time' timestamp must be a valid string.")
        raise ValueError("Invalid or missing 'receipt.server_time' timestamp field.")

    logger.info(
        "Validated 'receipt': agent_id=%s, server_time=%s, signature=%s...",
        agent_id_receipt, server_time, signature[:16]
    )

    logger.info("JSON validation and specific field verification successful!")
    return parsed_data


def save_json(data: Dict[str, Any], destination_path: Path) -> None:
    """
    Safely write JSON data to the destination path, creating parent directories if needed.

    Args:
        data (Dict[str, Any]): Dictionary data to serialize as JSON.
        destination_path (Path): Target file path for the output.

    Raises:
        IOError: If writing to the destination path fails.
    """
    logger.info("Preparing destination directory: %s", destination_path.parent)
    try:
        destination_path.parent.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        logger.error("Failed to create destination directory '%s': %s", destination_path.parent, e)
        raise IOError(f"Could not create destination directory: {e}") from e

    logger.info("Writing validated JSON to destination: %s", destination_path)
    try:
        with open(destination_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
        
        # Report destination file size in bytes
        dest_size = get_file_size_bytes(destination_path)
        logger.info("Successfully wrote destination file: %s (%d bytes)", destination_path, dest_size)
    except Exception as e:
        logger.error("Failed to write JSON to '%s': %s", destination_path, e)
        raise IOError(f"Could not write destination file: {e}") from e


def verify_integrity(source_path: Path, destination_path: Path) -> Tuple[str, str]:
    """
    Verify file integrity by computing and comparing SHA-256 checksums
    and reporting file sizes in bytes for both source and destination.

    Args:
        source_path (Path): Path to the original source file.
        destination_path (Path): Path to the written destination file.

    Returns:
        Tuple[str, str]: A tuple containing (source_checksum, destination_checksum).

    Raises:
        ValueError: If checksums do not match or sizes differ.
    """
    logger.info("Starting file size and SHA-256 integrity verification...")
    
    source_size = get_file_size_bytes(source_path)
    dest_size = get_file_size_bytes(destination_path)

    logger.info("Source file size: %d bytes | Destination file size: %d bytes", source_size, dest_size)
    
    if source_size != dest_size:
        logger.warning("Warning: Source file size (%d bytes) differs from destination file size (%d bytes).", source_size, dest_size)

    source_checksum = compute_sha256(source_path)
    dest_checksum = compute_sha256(destination_path)

    if source_checksum != dest_checksum:
        logger.critical(
            "Integrity verification FAILED! Source checksum (%s) does not match destination checksum (%s).",
            source_checksum, dest_checksum
        )
        raise ValueError(
            f"SHA-256 integrity mismatch: Source hash '{source_checksum}' != Destination hash '{dest_checksum}'"
        )

    logger.info("Integrity verification SUCCESSFUL! Checksums match and file sizes verified.")
    return source_checksum, dest_checksum


def main() -> int:
    """
    Main entry point for the JSON copy, field validation, size reporting, and integrity pipeline.

    Returns:
        int: Exit status code (0 for success, 1 for failure).
    """
    logger.info("Starting PREDICTED.json copy, validation, size reporting, and integrity pipeline...")
    
    try:
        # Determine source path
        source_path = resolve_source_path()
        
        # Report source file size in bytes early in the pipeline
        source_bytes = get_file_size_bytes(source_path)
        logger.info("Source file size confirmed: %d bytes", source_bytes)

        # Determine destination path (allow environment override or default)
        dest_path = DEFAULT_DESTINATION
        if "OUTPUT_PATH" in os.environ:
            dest_path = Path(os.environ["OUTPUT_PATH"])
            logger.info("Using environment override for destination: %s", dest_path)

        # Load, validate syntax, structure, and required fields (agent_id, handle, signature, timestamp)
        validated_data = load_and_validate_json(source_path)

        # Save validated JSON to destination
        save_json(validated_data, dest_path)

        # Verify cryptographic integrity and file sizes in bytes
        verify_integrity(source_path, dest_path)

        logger.info("Pipeline completed successfully with size reporting, schema validation, and verified integrity!")
        return 0

    except Exception as e:
        logger.critical("Pipeline failed with error: %s", e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
