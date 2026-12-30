"""Read single members of a remote zip with HTTP range requests."""
import io
import urllib.request


class RemoteFile(io.RawIOBase):
    """A read-only, seekable view of a URL. Refuses to continue if it changes."""

    def __init__(self, url, etag=None):
        if not url.startswith("https://"):
            raise ValueError("HTTPS only")
        self.url, self.position, self.downloaded = url, 0, 0
        with urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=30) as r:
            self.size, self.etag = int(r.headers["Content-Length"]), r.headers["ETag"]
        if etag and etag != self.etag:
            raise RuntimeError(f"{url} changed: expected {etag}, got {self.etag}")

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        self.position = {io.SEEK_SET: 0, io.SEEK_CUR: self.position, io.SEEK_END: self.size}[whence] + offset
        return self.position

    def readinto(self, buffer):
        end = min(self.position + len(buffer), self.size)
        if end <= self.position:
            return 0
        request = urllib.request.Request(self.url, headers={"Range": f"bytes={self.position}-{end - 1}", "If-Match": self.etag})
        with urllib.request.urlopen(request, timeout=60) as r:
            if r.status != 206:
                raise RuntimeError("server ignored the range request")
            data = r.read(end - self.position)
        buffer[:len(data)] = data
        self.position += len(data)
        self.downloaded += len(data)
        return len(data)


def open_remote(url, etag=None, block=1 << 18):
    raw = RemoteFile(url, etag)
    return raw, io.BufferedReader(raw, block)
