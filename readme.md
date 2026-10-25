
# USB Device Control & Monitoring Framework

A cross-platform cybersecurity framework designed to detect, monitor, audit, and restrict unauthorized USB device activity on endpoint systems.

## Overview

USB devices introduce potential security risks, including unauthorized data transfers, malware introduction, malicious hardware, and insider threats. Monitoring USB activity is an important component of endpoint security and data loss prevention.

The USB Device Control & Monitoring Framework aims to provide a centralized mechanism for identifying USB devices, enforcing authorization policies, auditing file activity, and generating security reports.

The project is being developed using a **Windows-first approach**, with support for multiple Linux distributions planned through platform-specific modules.

## Objectives

- Detect USB device connection and disconnection events.
- Identify devices using available hardware identifiers.
- Maintain configurable device allowlists and blocklists.
- Restrict unauthorized USB storage devices through OS-level controls.
- Audit file operations and data transfers involving USB storage.
- Record security events with timestamps and relevant metadata.
- Detect suspicious device activity and abnormal data movement.
- Generate structured audit logs and security reports.

## Key Features

### 1. USB Device Monitoring
- Real-time device connection and disconnection monitoring.
- Device identification using Vendor ID (VID), Product ID (PID), and serial number when available.
- Classification of detected devices by type.
- Timestamped device activity records.

### 2. Device Authorization
- Configurable allowlist and blocklist policies.
- Authorization decisions based on available device attributes.
- Logging of unauthorized connection attempts.
- Audit-only mode for testing policies before enforcement.

### 3. Device Control
- Integration with operating-system device-management mechanisms.
- Restriction of unauthorized USB storage devices.
- Logging of enforcement decisions and errors.
- Platform-specific enforcement implementations.

### 4. File Activity Auditing
- Monitoring supported file creation, deletion, and modification events.
- Auditing file movements between system storage and USB drives where detectable.
- Recording file paths, timestamps, and available event metadata.
- Optional file hashing for integrity verification.
- Detection of configurable suspicious activity patterns.

### 5. Logging and Reporting
- Structured USB activity logs.
- Security alerts for unauthorized devices.
- Audit records for policy decisions and enforcement actions.
- Exportable reports for security analysis and documentation.

## Architecture

The framework separates shared security logic from operating-system-specific functionality.

```text
USB Device Control & Monitoring Framework
                  |
        +---------+---------+
        |                   |
   Device Monitor      Policy Engine
        |                   |
        +---------+---------+
                  |
       Platform Abstraction
                  |
       +----------+----------+
       |                     |
 Windows Adapter        Linux Adapter
       |                     |
 Windows APIs            udev / Linux APIs
       |                     |
 Device Management       Device Management
                  |
        Audit & Logging
                  |
        Reporting Module
```

### Core Components

| Component | Responsibility |
|---|---|
| Device Monitor | Detects device arrival and removal |
| Device Model | Normalizes device information across platforms |
| Policy Engine | Evaluates allowlist and blocklist rules |
| Platform Adapter | Provides OS-specific monitoring and enforcement |
| File Auditor | Collects supported filesystem activity events |
| Event Logger | Records security and device activity |
| Database | Stores policies and audit records |
| Report Generator | Produces security reports |

## Technology Stack

### Programming Language
- Python

### Windows
- `pywin32`
- Windows device and Plug and Play APIs
- Windows device-management and filesystem-auditing facilities

### Linux
- `pyudev`
- udev
- Linux device-management and filesystem-auditing facilities

### Storage and Reporting
- SQLite
- Python logging
- CSV and HTML report generation
- `hashlib` for file hashing

### Development Tools
- Visual Studio Code
- Git and GitHub
- Draw.io for architecture diagrams

## Project Structure

```text
USB-Security-Framework/
├── core/
│   ├── device_model.py
│   ├── policy_engine.py
│   └── event_logger.py
├── platforms/
│   ├── windows/
│   │   ├── monitor.py
│   │   └── enforcer.py
│   └── linux/
│       ├── monitor.py
│       └── enforcer.py
├── auditing/
│   ├── file_monitor.py
│   └── report_generator.py
├── storage/
│   ├── database.py
│   └── policies.json
├── tests/
├── main.py
├── requirements.txt
└── README.md
```

This structure represents the planned architecture. Modules will be added as development progresses.

## Development Roadmap

### Phase 1: USB Detection
- [ ] Detect USB device arrival and removal on Windows.
- [ ] Retrieve available device identifiers.
- [ ] Record timestamped device events.

### Phase 2: Authorization Engine
- [ ] Implement allowlist and blocklist policies.
- [ ] Normalize device attributes.
- [ ] Log authorization decisions.
- [ ] Test in audit-only mode.

### Phase 3: Windows Device Enforcement
- [ ] Integrate supported Windows device-control mechanisms.
- [ ] Restrict unauthorized USB storage devices.
- [ ] Verify enforcement and recovery procedures.

### Phase 4: File Auditing
- [ ] Monitor supported filesystem operations.
- [ ] Record relevant file activity metadata.
- [ ] Implement optional file hashing.
- [ ] Evaluate suspicious data movement patterns.

### Phase 5: Reporting
- [ ] Implement structured event storage.
- [ ] Generate audit reports.
- [ ] Add configurable alerts.
- [ ] Validate report accuracy.

### Phase 6: Linux Support
- [ ] Implement Linux device monitoring.
- [ ] Add Linux-specific enforcement.
- [ ] Integrate filesystem auditing.
- [ ] Test across multiple Linux distributions.

## Security Considerations

- Device identifiers may be missing, duplicated, or spoofed.
- Vendor ID and Product ID alone are insufficient to establish device trust.
- Device enforcement may require administrator or root privileges.
- Monitoring and enforcement capabilities differ between operating systems.
- Filesystem watchers may miss events and should not be treated as complete security auditing mechanisms.
- USB device blocking must be tested carefully to avoid disrupting essential peripherals.
- Audit logs should be protected against unauthorized modification.
- File paths, usernames, and device serial numbers may contain sensitive information and should be handled appropriately.

## Expected Outcomes

The completed framework aims to provide:

- USB device activity monitoring.
- Allowlist and blocklist policy enforcement.
- Unauthorized device alerts.
- File activity audit records.
- Suspicious activity indicators.
- Exportable USB security reports.
- A reusable architecture for Windows and multiple Linux distributions.

## Project Status

**Status:** In Development

The initial development target is Windows. Linux support, comprehensive file auditing, and advanced enforcement will be implemented and validated in subsequent phases.

## Disclaimer

This project is intended for educational, defensive cybersecurity, and authorized endpoint-security testing.

Test device-control functionality only on systems you own or are authorized to administer. Review the effects of enforcement policies before deploying them on production systems.

## License

Choose an appropriate open-source license before distributing the project. See the repository's `LICENSE` file for applicable terms.
