"""
Tests for the server file upload endpoint, the one behind
Server > Files > Upload > (Files | Folders).

The helpers below send the same sequence of requests the browser sends from
app/frontend/static/assets/js/shared/upload.js: one initial request announcing
the file, then one request per chunk. For folder uploads the browser puts the
file's folder (from webkitRelativePath) in the "location" header, so a file
picked as "world/region/r.0.0.mca" while the user is in "plugins" is sent with
location "plugins/world/region" and fileName "r.0.0.mca".
"""

import hashlib
import logging
import shutil
import uuid
from pathlib import Path

import pytest

from app.classes.models.management import HelpersManagement
from app.classes.models.servers import HelperServers
from app.classes.web.routes.api.crafty.upload.index import ApiFilesUploadHandler


def relative_dir(relative_path: str) -> str:
    """Python mirror of get_upload_relative_dir() in upload.js"""
    return relative_path.rpartition("/")[0]


def upload_location(base_path: str, relative_path: str) -> str:
    """Python mirror of get_upload_location() in upload.js"""
    return "/".join(part for part in (base_path, relative_dir(relative_path)) if part)


class Uploader:
    """Send uploads the way uploadFile() in upload.js does."""

    def __init__(self, api, token, server_id, project_root):
        self.api = api
        self.token = token
        self.url = f"/api/v2/servers/{server_id}/files/upload/"
        self.project_root = project_root
        self.file_ids = []

    def post(self, headers, body=b""):
        return self.api.request(
            "POST", self.url, token=self.token, headers=headers, raw_body=body
        )

    def upload(self, location, file_name, content: bytes, chunk_size=4):
        """Upload one file. Returns the responses, initial request first."""
        file_id = str(uuid.uuid4())
        self.file_ids.append(file_id)
        total_chunks = max(1, -(-len(content) // chunk_size))
        base_headers = {
            "chunked": "true",
            "fileSize": str(len(content)),
            "totalChunks": str(total_chunks),
            "fileName": file_name,
            "location": location,
            "fileId": file_id,
        }
        responses = [self.post(base_headers)]
        if responses[0].status != 200:
            return responses
        for i in range(total_chunks):
            chunk = content[i * chunk_size : (i + 1) * chunk_size]
            headers = dict(
                base_headers,
                chunkId=str(i),
                chunkHash=hashlib.sha256(chunk).hexdigest(),
            )
            responses.append(self.post(headers, chunk))
        return responses

    def upload_folder(self, base_path, files: dict):
        """Upload {webkitRelativePath: content} as picked with the folder input."""
        return {
            relative_path: self.upload(
                upload_location(base_path, relative_path),
                relative_path.rpartition("/")[2],
                content,
            )
            for relative_path, content in files.items()
        }

    def cleanup(self):
        """Remove chunk folders left in <project root>/temp by rejected uploads."""
        for file_id in self.file_ids:
            shutil.rmtree(Path(self.project_root, "temp", file_id), ignore_errors=True)


@pytest.fixture(name="server_dir")
def fixture_server_dir(crafty_helper, make_server) -> Path:
    """Directory of a real server. The superuser has access to every server."""
    HelpersManagement.set_master_server_dir(crafty_helper.servers_dir)
    server_id = make_server()
    return Path(HelperServers.get_server_data_by_id(server_id)["path"])


@pytest.fixture(name="uploader")
def fixture_uploader(api, superuser, server_dir, crafty_controller):
    uploader = Uploader(
        api,
        api.token(superuser),
        server_dir.name,
        crafty_controller.project_root,
    )
    yield uploader
    uploader.cleanup()


def assert_completed(responses):
    assert [r.status for r in responses] == [200] * len(responses), [
        (r.status, r.body) for r in responses
    ]
    assert responses[-1].body["status"] == "completed"


# ---------------------------------------------------------------- folder upload
def test_folder_upload_recreates_nested_structure_at_server_root(uploader, server_dir):
    world = {
        "world/level.dat": b"level data",
        "world/region/r.0.0.mca": b"region 0 0 bytes",
        "world/region/r.0.-1.mca": b"another region file",
        "world/DIM-1/data/raids.dat": b"raids",
    }
    for responses in uploader.upload_folder("", world).values():
        assert_completed(responses)

    for relative_path, content in world.items():
        assert (server_dir / relative_path).read_bytes() == content


def test_folder_upload_into_current_subdirectory(uploader, server_dir):
    (server_dir / "plugins").mkdir()

    for responses in uploader.upload_folder(
        "plugins", {"MyPlugin/config.yml": b"enabled: true\n"}
    ).values():
        assert_completed(responses)

    assert (server_dir / "plugins/MyPlugin/config.yml").read_bytes() == (
        b"enabled: true\n"
    )


def test_folder_upload_merges_into_existing_folder(uploader, server_dir):
    (server_dir / "world").mkdir()
    (server_dir / "world" / "keep.txt").write_bytes(b"keep")

    for responses in uploader.upload_folder("", {"world/new.txt": b"new"}).values():
        assert_completed(responses)

    assert (server_dir / "world/keep.txt").read_bytes() == b"keep"
    assert (server_dir / "world/new.txt").read_bytes() == b"new"


def test_initial_request_accepts_folder_that_does_not_exist_yet(uploader):
    response = uploader.upload("brand/new/folder", "file.txt", b"data")[0]

    assert response.status == 200
    assert response.body["status"] == "ok"


def test_empty_file_inside_folder_is_written(uploader, server_dir):
    files = {"world/session.lock": b"", "world/level.dat": b"level"}

    for responses in uploader.upload_folder("", files).values():
        assert_completed(responses)

    empty = server_dir / "world/session.lock"
    assert empty.is_file()
    assert empty.stat().st_size == 0


def test_folder_name_matching_existing_file_is_rejected(uploader, server_dir):
    (server_dir / "world").write_bytes(b"i am a file")

    responses = uploader.upload_folder("", {"world/region/r.0.0.mca": b"data"})
    response = responses["world/region/r.0.0.mca"][0]

    assert response.status == 400
    assert response.body["error"] == "INVALID_PATH"
    # upload.js shows the error text it finds in data.message
    assert "world" in response.body["data"]["message"]
    assert (server_dir / "world").read_bytes() == b"i am a file"


def test_folder_upload_cannot_escape_server_directory(uploader, server_dir):
    responses = uploader.upload("../escaped", "evil.txt", b"data")

    assert responses[0].status == 403
    assert responses[0].body["error"] == "NOT_AUTHORIZED"
    assert not (server_dir.parent / "escaped").exists()


def test_folder_upload_creates_audit_entry_per_file(uploader, caplog):
    with caplog.at_level(logging.INFO, logger="audit_log"):
        uploader.upload_folder("", {"world/a.txt": b"a", "world/b/c.txt": b"c"})

    messages = [r.getMessage() for r in caplog.records if r.name == "audit_log"]
    assert messages == ["Uploaded file a.txt", "Uploaded file c.txt"]


# ------------------------------------------------------------------ file upload
def test_multiple_files_upload_to_current_directory(uploader, server_dir):
    files = {"server.properties": b"motd=hi\n", "ops.json": b"[]"}
    for name, content in files.items():
        assert_completed(uploader.upload("", name, content))

    for name, content in files.items():
        assert (server_dir / name).read_bytes() == content


def test_empty_chunk_for_non_empty_file_is_rejected(uploader, server_dir):
    file_id = str(uuid.uuid4())
    uploader.file_ids.append(file_id)
    headers = {
        "chunked": "true",
        "fileSize": "10",
        "totalChunks": "1",
        "fileName": "file.txt",
        "location": "",
        "fileId": file_id,
        "chunkId": "0",
        "chunkHash": hashlib.sha256(b"").hexdigest(),
    }

    response = uploader.post(headers)

    assert response.status == 400
    assert not (server_dir / "file.txt").exists()


# ---------------------------------------------------------- get_existing_parent
def test_get_existing_parent_returns_closest_existing_directory(tmp_path):
    missing = tmp_path / "a" / "b" / "c"

    assert ApiFilesUploadHandler.get_existing_parent(missing) == tmp_path
    assert ApiFilesUploadHandler.get_existing_parent(tmp_path) == tmp_path


def test_get_existing_parent_returns_file_blocking_the_path(tmp_path):
    blocker = tmp_path / "world"
    blocker.write_bytes(b"")

    found = ApiFilesUploadHandler.get_existing_parent(blocker / "region")

    assert found == blocker
    assert not found.is_dir()
