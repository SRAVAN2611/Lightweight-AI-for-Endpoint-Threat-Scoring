import unittest
from unittest.mock import patch

from src.agent import calculate_threat_score


class TestAgent(unittest.TestCase):
    @patch("src.agent.collector.collect_processes")
    @patch("src.agent.collector.collect_ports")
    @patch("src.agent.collector.collect_failed_logins_windows")
    def test_calculate_threat_score_structure(
        self,
        mock_failed_logins,
        mock_collect_ports,
        mock_collect_processes,
    ):
        mock_collect_processes.return_value = [
            {"pid": 1, "name": "System", "username": "NT AUTHORITY\\SYSTEM"},
            {"pid": 2, "name": "old_agent", "username": "lab_user"},
        ]
        mock_collect_ports.return_value = [
            {"local_port": 445, "remote_port": None, "pid": 2},
        ]
        mock_failed_logins.return_value = 3

        result = calculate_threat_score()

        self.assertIsInstance(result, dict)
        self.assertIn("score", result)
        self.assertIn("process_count", result)
        self.assertIn("failed_logins", result)

        self.assertIsInstance(result["score"], int)
        self.assertIsInstance(result["process_count"], int)
        self.assertIsInstance(result["failed_logins"], int)


if __name__ == "__main__":
    unittest.main()
