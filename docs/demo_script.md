# Demo script

No administrator privileges and no live network access are required.

```bash
python main.py
python main.py --scenario arpspoof
python main.py --duration 30 --interval 2
python dashboard/app.py
python tests/run_demo.py
```

Demo scenarios are defined in `main.py:build_demo_packets()` and use RFC 5737 documentation addresses.
