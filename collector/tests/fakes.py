"""A fake host: commands answered from a table, so the collector runs without Proxmox or Docker."""

import json

from veltrix_collector.util import CommandError

IMAGE_A = "sha256:" + "a" * 64
IMAGE_B = "sha256:" + "b" * 64


def inspect(name, image_id=IMAGE_A, image="nginx:1.27", **extra):
    data = {
        "Id": (name.encode().hex() * 8)[:64],
        "Name": f"/{name}",
        "Image": image_id,
        "Config": {
            "Image": image,
            "User": "101",
            "Env": ["PASSWORD=hunter2"],
            "Cmd": ["--secret", "x"],
            "Labels": {"com.docker.compose.project": "web", "app.api_token": "x", "veltrix.branch": "1"},
            "Healthcheck": {"Test": ["CMD", "true"]},
        },
        "State": {"Status": "running", "Health": {"Status": "healthy"}},
        "HostConfig": {
            "Privileged": False,
            "Memory": 268435456,
            "MemorySwap": 268435456,
            "RestartPolicy": {"Name": "unless-stopped"},
            "NetworkMode": "web_default",
            "Devices": [{"PathOnHost": "/dev/dri", "PathInContainer": "/dev/dri"}],
            "CapAdd": None,
            "PortBindings": {
                "80/tcp": [{"HostIp": "", "HostPort": "8080"}],
                "53/udp": [{"HostIp": "127.0.0.1", "HostPort": "53"}],
            },
        },
        "Mounts": [
            {
                "Type": "volume",
                "Name": "web_data",
                "Source": "/var/lib/docker/volumes/web_data/_data",
                "Destination": "/data",
                "RW": True,
            },
            {"Type": "bind", "Source": "/etc/web.conf", "Destination": "/etc/web.conf", "RW": False},
        ],
    }
    data.update(extra)
    return data


def image(image_id=IMAGE_A, repo="nginx"):
    return {
        "Id": image_id,
        "Created": "2026-12-01T10:00:00Z",
        "RepoDigests": [f"other/mirror@sha256:{'c' * 64}", f"{repo}@sha256:{'d' * 64}"],
    }


class FakeDocker:
    """`docker ...` commands of one guest."""

    def __init__(self, containers, images, present=True):
        self.containers, self.images, self.present = containers, images, present
        self.fail = False

    def __call__(self, cmd, timeout=60, stdout=None):
        if self.fail:
            raise CommandError("guest unreachable")
        if cmd[:2] == ["sh", "-c"]:
            return "/usr/bin/docker\n" if self.present else ""
        if cmd[:2] == ["docker", "ps"]:
            return "".join(c["Id"] + "\n" for c in self.containers)
        if cmd[:2] == ["docker", "inspect"]:
            return json.dumps(self.containers)
        if cmd[:3] == ["docker", "image", "inspect"]:
            if cmd[3] not in self.images:
                raise CommandError("No such image")
            return json.dumps([self.images[cmd[3]]])
        if cmd[:2] == ["docker", "save"]:
            stdout.write(b"tar of " + cmd[2].encode())
            return ""
        raise CommandError(f"unexpected {cmd}")
