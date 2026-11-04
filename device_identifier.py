import subprocess
import json


def get_usb_devices():
    """Return connected USB devices reported by Windows PnP."""

    powershell_script = r"""
    Get-PnpDevice -PresentOnly |
    Where-Object {
    $_.InstanceId -like 'USB\VID_*' -or
    $_.InstanceId -like 'USBSTOR\*'
} |
    Select-Object FriendlyName, InstanceId, Class, Status |
    ConvertTo-Json -Depth 3
    """

    result = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy", "Bypass",
            "-Command", powershell_script
        ],
        capture_output=True,
        text=True,
        check=True
    )

    output = result.stdout.strip()

    if not output:
        return []

    devices = json.loads(output)

    # PowerShell returns a dictionary for one device,
    # but a list for multiple devices.
    if isinstance(devices, dict):
        devices = [devices]

    return devices


def extract_vid_pid(instance_id):
    """Extract standard USB VID/PID from the device instance ID."""

    vid = None
    pid = None

    for part in instance_id.split("\\"):
        if "VID_" in part:
            vid = part.split("VID_")[1][:4]

        if "PID_" in part:
            pid = part.split("PID_")[1][:4]

    return vid, pid


if __name__ == "__main__":
    devices = get_usb_devices()

    for device in devices:
        instance_id = device.get("InstanceId", "")
        vid, pid = extract_vid_pid(instance_id)

        print("-" * 50)
        print("Name:", device.get("FriendlyName"))
        print("Class:", device.get("Class"))
        print("Status:", device.get("Status"))
        print("VID:", vid)
        print("PID:", pid)
        print("Instance ID:", instance_id)