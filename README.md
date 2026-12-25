# Home Network Auditor

Lists devices that answer ping on your home network, marks new ones and checks a few risky ports.

**Only scan a network you own or have permission to test.** Do not use it on university, work or public Wi-Fi.

## Run
    python audit.py 192.168.1.0/24

## Limitations
Devices that ignore ping are missed. Phones with private Wi-Fi addresses can show as new. The first run marks everything NEW and remembers it, so it is not a list of trusted devices until you check it. `known_devices.json` is private: do not upload it.
