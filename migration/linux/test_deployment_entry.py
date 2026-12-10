import unittest
from unittest.mock import Mock,patch

from compose_plan import Hold
import deployment_entry as e

IDS=[str(i)*64 for i in range(1,5)]


class EntryTests(unittest.TestCase):
    def check(self,raw,new=None,existing=None):
        new=new or Mock(return_value={"state":"inventory_pass"})
        existing=existing or Mock(return_value={"state":"structure_verified",
                                               "container_ids":dict(zip(e.adoption.ROLES,IDS))})
        command=Mock(return_value=raw)
        with patch.object(e.trust,"verify_local") as verify:
            result=e.assess({}, {}, command,new_inventory=new,existing_inventory=existing)
            verify.assert_called_once_with({}, {}, command)
        return result,new,existing

    def test_empty_preprovisioned_path(self):
        result,new,existing=self.check("")
        self.assertEqual(result["mode"],"preprovisioned_install_candidate")
        new.assert_called_once()
        existing.assert_not_called()

    def test_existing_stack_path(self):
        result,new,existing=self.check("\n".join(IDS))
        self.assertEqual(result["mode"],"existing_adoption_candidate")
        new.assert_not_called()
        existing.assert_called_once()

    def test_partial_duplicate_and_unavailable_hold(self):
        for raw in (None,IDS[0],"\n".join([IDS[0]]*4),"foreign"):
            with self.subTest(raw=raw),self.assertRaises(Hold):
                self.check(raw)

    def test_failed_inventory_and_changed_container_set(self):
        with self.assertRaises(Hold):
            self.check("",new=Mock(return_value={"state":"hold"}))
        with self.assertRaises(Hold):
            self.check("\n".join(IDS),existing=Mock(return_value={"state":"structure_verified",
                         "container_ids":dict(zip(e.adoption.ROLES,IDS[:3]+["f"*64]))}))

    def test_release_check_precedes_any_inventory(self):
        command=Mock()
        with patch.object(e.trust,"verify_local",side_effect=Hold("fixture")):
            with self.assertRaises(Hold):
                e.assess({}, {},command)
        command.assert_not_called()


if __name__=="__main__":
    unittest.main()
