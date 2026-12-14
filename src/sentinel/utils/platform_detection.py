import platform

def current_platform():
    name=platform.system().lower()
    return name if name in {"linux","windows"} else "unsupported"

def platform_status():
    return {"operating_system":current_platform(),"platform_release":platform.release(),
      "machine":platform.machine(),"python":platform.python_version()}
