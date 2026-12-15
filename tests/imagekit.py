"""Build container image tarballs for tests, without Docker.

build_image(path, layers) writes what `docker save` (fmt="docker") or an OCI
archive (fmt="oci") would contain. Each layer is a dict of path -> content:
    bytes / str          a regular file
    ("symlink", target)  a symbolic link
    ("whiteout",)        deletes the path in lower layers (".wh.name")
    ("opaque",)          the folder hides everything lower layers put in it
"""

import gzip
import hashlib
import io
import json
import tarfile
import time


def _layer_bytes(files, compress):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, content in files.items():
            folder, _, base = name.rpartition("/")
            if isinstance(content, tuple) and content[0] == "whiteout":
                name, content = f"{folder}/.wh.{base}" if folder else f".wh.{base}", b""
            elif isinstance(content, tuple) and content[0] == "opaque":
                name, content = f"{name}/.wh..wh..opq", b""
            info = tarfile.TarInfo(name)
            info.mtime = int(time.time())
            if isinstance(content, tuple) and content[0] == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = content[1]
                tar.addfile(info)
                continue
            data = content.encode() if isinstance(content, str) else content
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    raw = buffer.getvalue()
    return gzip.compress(raw) if compress else raw


def _add(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def build_image(path, layers, fmt="docker", compress=True, tag="example/app:1.0"):
    blobs = [_layer_bytes(files, compress) for files in layers]
    with tarfile.open(path, "w") as tar:
        if fmt == "docker":
            names = []
            for index, blob in enumerate(blobs):
                name = f"{index:064x}/layer.tar"
                _add(tar, name, blob)
                names.append(name)
            _add(tar, "manifest.json", json.dumps(
                [{"Config": "config.json", "RepoTags": [tag], "Layers": names}]).encode())
            _add(tar, "config.json", b"{}")
            return
        descriptors = []
        for blob in blobs:
            digest = hashlib.sha256(blob).hexdigest()
            _add(tar, f"blobs/sha256/{digest}", blob)
            descriptors.append({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                                "digest": f"sha256:{digest}", "size": len(blob)})
        manifest = json.dumps({"schemaVersion": 2, "layers": descriptors}).encode()
        digest = hashlib.sha256(manifest).hexdigest()
        _add(tar, f"blobs/sha256/{digest}", manifest)
        _add(tar, "oci-layout", b'{"imageLayoutVersion": "1.0.0"}')
        _add(tar, "index.json", json.dumps({"schemaVersion": 2, "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": f"sha256:{digest}", "size": len(manifest),
            "annotations": {"org.opencontainers.image.ref.name": tag}}]}).encode())


def jar(entries):
    """A jar (zip) from name -> bytes/str."""
    buffer = io.BytesIO()
    import zipfile
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()
