"""Find quantum-vulnerable crypto and produce a CycloneDX CBOM."""

__version__ = "1.0.0"

from .scanner import Finding, Report, scan_certificate, scan_path, scan_text, scan_tls  # noqa: E402

__all__ = ["Finding", "Report", "scan_certificate", "scan_path", "scan_text", "scan_tls"]
