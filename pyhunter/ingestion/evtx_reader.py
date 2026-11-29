
import xml.etree.ElementTree as ET
from pathlib import Path

from Evtx.Evtx import Evtx


NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def read_evtx(file_path):
    """
    Read Windows EVTX files and extract
    failed authentication events (Event ID 4625).
    """

    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError(
            f"EVTX file not found: {file_path}"
        )

    events = []

    try:
        with Evtx(str(file_path)) as log:

            for record in log.records():

                try:
                    root = ET.fromstring(record.xml())
                    try:
                        record_id = record.record_num()
                    except (AttributeError, TypeError, ValueError):
                        record_id = None

                    system = root.find("e:System", NS)
                    event_data = root.find("e:EventData", NS)

                    if system is None:
                        continue

                    event_id_element = system.find("e:EventID", NS)

                    if event_id_element is None:
                        continue

                    event_id = int(event_id_element.text)

                    # Only process failed logon events
                    if event_id != 4625:
                        continue

                    timestamp_element = system.find(
                        "e:TimeCreated", NS
                    )

                    timestamp = None

                    if timestamp_element is not None:
                        timestamp = timestamp_element.attrib.get(
                            "SystemTime"
                        )

                    computer_element = system.find(
                        "e:Computer", NS
                    )

                    computer = (
                        computer_element.text
                        if computer_element is not None
                        else None
                    )

                    data = {}

                    if event_data is not None:

                        for item in event_data.findall(
                            "e:Data", NS
                        ):

                            name = item.attrib.get("Name")

                            if name:
                                data[name] = item.text

                    event = {
                        "record_id": record_id,
                        "timestamp": timestamp,
                        "source": "Security.evtx",
                        "event_type": "authentication_failure",
                        "event_id": event_id,
                        "hostname": computer,
                        "username": data.get("TargetUserName"),
                        "src_ip": data.get("IpAddress"),
                        "logon_type": data.get("LogonType"),
                        "status": data.get("Status"),
                        "sub_status": data.get("SubStatus"),
                        "authentication_package": data.get(
                            "AuthenticationPackageName"
                        ),
                        "process_name": data.get("ProcessName")
                    }

                    events.append(event)

                except ET.ParseError:
                    # Skip malformed XML records
                    continue

    except FileNotFoundError:
        raise

    except Exception as error:
        raise RuntimeError(
            f"Error reading EVTX file: {error}"
        ) from error

    return events
