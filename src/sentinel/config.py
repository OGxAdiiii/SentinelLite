"""TOML configuration loader using Python's standard library."""
import tomllib
from pathlib import Path
DEFAULTS={"threshold":5,"window_minutes":10,"monitor_interval_seconds":5,
          "linux_log_path":None,"report_path":"reports/sentinel-report.json"}

def load_config(path=None):
    config=dict(DEFAULTS)
    if path is None:
        path=Path("config/sentinel.toml")
        if not path.is_file():return config
    try:
        with Path(path).open("rb") as handle:supplied=tomllib.load(handle)
    except (OSError,tomllib.TOMLDecodeError) as exc:raise ValueError(f"Unable to load configuration: {exc}") from exc
    for key in DEFAULTS:
        if key in supplied:config[key]=supplied[key]
    if int(config["threshold"])<2 or int(config["window_minutes"])<1 or int(config["monitor_interval_seconds"])<1:
        raise ValueError("threshold must be >= 2; window_minutes and monitor_interval_seconds must be >= 1")
    return config
