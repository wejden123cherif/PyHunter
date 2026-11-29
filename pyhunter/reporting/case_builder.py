"""Build a structured investigation case from pipeline results."""
from pyhunter.reporting.reports import build_report


def build_case(results):
    """Return report-ready investigation data without altering source results."""
    return build_report(results)


__all__ = ["build_case"]
