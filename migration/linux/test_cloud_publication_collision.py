"""Real filesystem collision regression with only UID and sample inputs mocked."""
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import cloud_resource_publish as resource
import cloud_controller_publish as controller

class PublicationCollisionTests(unittest.TestCase):
    def check_collision(self,kind):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            name=resource.NAME if kind=="resource" else controller.NAME
            prefix=".sample-" if kind=="resource" else ".status-"
            owner=resource.WRITER if kind=="resource" else 0
            occupied=root/(prefix+"a"*32)
            occupied.write_bytes(b"existing unrelated temporary file")
            # The real O_EXCL call must fail, never unlink the pre-existing
            # inode or publish a snapshot. Simulate the dedicated identity
            # without changing CI ownership or running a privileged test.
            before=occupied.stat()
            with patch.object(os,"geteuid",return_value=owner), \
                 patch.object(os,"getegid",return_value=resource.READER_GROUP), \
                 patch.object(os,"fstat",return_value=SimpleNamespace(st_uid=owner,
                    st_gid=resource.READER_GROUP,st_mode=0o40750)), \
                 patch.object(resource.secrets,"token_hex",return_value="a"*32), \
                 patch.object(resource,"node_id",return_value="b"*32), \
                 patch.object(resource.metrics,"collect",return_value={"fixture":True}):
                with self.assertRaises(FileExistsError):
                    if kind=="resource":
                        resource.publish(directory,"unused-node")
                    else:
                        controller.publish_redacted(directory,name,{"fixture":True})
            after=occupied.stat()
            self.assertEqual((before.st_dev,before.st_ino),(after.st_dev,after.st_ino))
            self.assertEqual(occupied.read_bytes(),b"existing unrelated temporary file")
            self.assertFalse((root/name).exists())
            self.assertEqual(list(root.iterdir()),[occupied])

    def test_resource_collision(self):
        self.check_collision("resource")

    def test_controller_collision(self):
        self.check_collision("controller")
