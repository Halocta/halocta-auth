"""Compose settings shared by the management and light edition builders."""


def configure_backups(model):
    """Both installers run backup-init before starting the read-only API."""
    api = model["services"]["api"]
    model["volumes"].setdefault("config-backups", {})
    api["environment"]["HALOCTA_BACKUP_DIR"] = "/backups"
    mount = "config-backups:/backups"
    for volume in api["volumes"]:
        if isinstance(volume, str):
            parts = volume.split(":")
            if (parts[1] if len(parts) > 1 else parts[0]) == "/backups":
                if volume not in (mount, mount + ":rw"):
                    raise ValueError("Unexpected management API mount at /backups")
                break
        elif volume.get("target") == "/backups":
            if volume.get("source") != "config-backups" or volume.get("type") != "volume" or volume.get("read_only"):
                raise ValueError("Unexpected management API mount at /backups")
            break
    else:
        api["volumes"].append(mount)
    model["services"]["backup-init"] = dict(
        image=api["image"], profiles=["installation"], network_mode="none", read_only=True,
        volumes=[mount], user="0:0", cap_drop=["ALL"], cap_add=["CHOWN", "FOWNER"],
        security_opt=["no-new-privileges:true"], entrypoint=["sh", "-ec"],
        command=["chmod 0700 /backups && chown 65532:65532 /backups"])
