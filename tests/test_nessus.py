from pathlib import Path
from unittest.mock import Mock, patch
import warnings

import pytest
import requests
from urllib3.exceptions import InsecureRequestWarning

from assessment_collector.nessus import EXPORTS, NessusClient, NessusCollector, NessusError
from assessment_collector.utils import normalize_output_tree


def response(payload=None, status=200):
    result = Mock()
    result.json.return_value = payload or {}
    result.raise_for_status.side_effect = None if status < 400 else requests.HTTPError(response=result)
    result.status_code = status
    result.text = ""
    return result


def test_api_error_is_wrapped():
    session = Mock()
    session.request.side_effect = requests.Timeout("late")
    with pytest.raises(NessusError, match="request failed"):
        NessusClient("https://nessus", session=session).list_scans()


@patch("assessment_collector.nessus.time.sleep", return_value=None)
def test_export_polling_waits_until_ready(_sleep):
    session = Mock()
    session.request.side_effect = [response({"status": "loading"}), response({"status": "ready"})]
    NessusClient("https://nessus", session=session).wait_for_export(7, 9, poll_interval=0, poll_timeout=3)
    assert session.request.call_count == 2


@patch("assessment_collector.nessus.time.sleep", return_value=None)
def test_export_polling_retries_transient_server_error(_sleep):
    session = Mock()
    session.request.side_effect = [response(status=500), response({"status": "ready"})]
    NessusClient("https://nessus", session=session).wait_for_export(170, 1047954425, poll_interval=0)
    assert session.request.call_count == 2


@patch("assessment_collector.nessus.time.sleep", return_value=None)
def test_export_start_retries_conflict_until_accepted(_sleep):
    session = Mock()
    session.request.side_effect = [response({"error": "An export is already being processed"}, 409),
                                   response({"file": 123})]
    client = NessusClient("https://nessus", session=session)
    assert client.start_export(168, EXPORTS["csv"], retry_interval=0) == 123
    assert session.request.call_count == 2


@patch("assessment_collector.nessus.time.sleep", return_value=None)
def test_export_start_reports_persistent_conflict(_sleep):
    session = Mock()
    session.request.side_effect = [response({"error": "Scan is currently running"}, 409)] * 3
    client = NessusClient("https://nessus", session=session)
    with pytest.raises(NessusError, match="scan may still be running.*Scan is currently running"):
        client.start_export(168, EXPORTS["csv"], max_attempts=3, retry_interval=0)


def test_export_payloads_include_two_pdf_layouts():
    assert EXPORTS["pdf_host"].payload["chapters"] == "vuln_hosts_summary"
    assert EXPORTS["pdf_plugin"].payload["chapters"] == "vuln_by_plugin"


def test_insecure_request_warning_is_scoped_and_suppressed():
    session = Mock()

    def emit_warning(*_args, **_kwargs):
        warnings.warn("unverified", InsecureRequestWarning)
        return response({"scans": []})

    session.request.side_effect = emit_warning
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert NessusClient("https://nessus", verify_tls=False, session=session).list_scans() == []
    assert caught == []


def test_other_warning_categories_are_not_suppressed():
    session = Mock()

    def emit_warning(*_args, **_kwargs):
        warnings.warn("application warning", RuntimeWarning)
        return response({"scans": []})

    session.request.side_effect = emit_warning
    with pytest.warns(RuntimeWarning, match="application warning"):
        NessusClient("https://nessus", verify_tls=False, session=session).list_scans()


def test_export_names_survive_finalization(tmp_path: Path):
    session = Mock()
    download = response()
    download.iter_content.return_value = [b"report"]
    session.request.return_value = download
    client = NessusClient("https://nessus", session=session)
    collector = NessusCollector(client, tmp_path)
    scans = [
        ({"id": 1, "name": "ITQ backend servers (172.26.79.0/24)"}, ["pdf_host", "pdf_plugin"]),
        ({"id": 2, "name": "Old server range (SJD servers) (172.25.30.0/24)"}, ["pdf_plugin"]),
        ({"id": 3, "name": "😀" * 130}, ["pdf_host", "pdf_plugin", "csv", "nessus"]),
    ]
    with patch.object(client, "start_export", return_value=42), patch.object(client, "wait_for_export"):
        result = collector.collect(scans)

    assert result.success
    assert normalize_output_tree(tmp_path) == []
    assert [path.name for path in result.files[:3]] == [
        "ITQ_backend_servers_(172.26.79.0_24)_by_host.pdf",
        "ITQ_backend_servers_(172.26.79.0_24)_by_plugin.pdf",
        "Old_server_range_(SJD_servers)_(172.25.30.0_24)_by_plugin.pdf",
    ]
    for path, key in zip(result.files[3:], scans[2][1], strict=True):
        spec = EXPORTS[key]
        assert path.name.endswith(f"_3_{spec.postfix}{spec.extension}")
        assert len(path.name) <= 71
        assert path.read_bytes() == b"report"
