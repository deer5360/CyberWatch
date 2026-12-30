import unittest;
import main;
import tempfile;

class TestCyberWatch(unittest.TestCase):

    def testConvertTime(self):
        self.assertEqual(main.convertTime("01:00:00"), 3600);
        self.assertEqual(main.convertTime("00:00:00"), 0);
        self.assertEqual(main.convertTime("00:01:00"), 60);
        self.assertEqual(main.convertTime("01:01:01"), 3661);
        self.assertEqual(main.convertTime("23:59:59"), 86399);

    def testInvalidTimestamp(self):
        self.assertTrue(main.invalidTimestamp("25:00:00"));
        self.assertFalse(main.invalidTimestamp("12:30:45"));
        self.assertTrue(main.invalidTimestamp("12:60:00"));
        self.assertTrue(main.invalidTimestamp("12:00:60"));
        self.assertTrue(main.invalidTimestamp("abc"));
        self.assertTrue(main.invalidTimestamp("12-30-45"));
        self.assertFalse(main.invalidTimestamp("00:00:00"));
        self.assertFalse(main.invalidTimestamp("23:59:59"));

    def testAlertLogins(self):
        self.assertTrue(main.alertLogins([0,2,4,6,8], 5, 60));
        self.assertFalse(main.alertLogins([0,20,40,60,80], 5, 60));
        self.assertTrue(main.alertLogins([0,15,30,45,60], 5, 60));
        self.assertFalse(main.alertLogins([0,15,30,45,61], 5, 60));
        self.assertFalse(main.alertLogins([0,2,4], 5, 60));
        self.assertFalse(main.alertLogins([], 5, 60));
        self.assertTrue(main.alertLogins([0,120,240,360,480], 5, 600));
        self.assertTrue(main.alertLogins([0,100,102,104,106,108], 5, 60));

    def testDetectCompromise(self):
        self.assertTrue(main.detectCompromise([0,2,4,6,8], [15], 5));
        self.assertTrue(main.detectCompromise([0,2,4,6,8], [68], 5));
        self.assertFalse(main.detectCompromise([0,2,4,6,8], [69], 5));
        self.assertFalse(main.detectCompromise([0,2,4,6,8], [7], 5));
        self.assertFalse(main.detectCompromise([0,2,4,6,8], [8], 5));
        self.assertFalse(main.detectCompromise([0,2,4], [10], 5));
        self.assertFalse(main.detectCompromise([0,2,4,6,8], [], 5));
        self.assertFalse(main.detectCompromise([0,20,40,60,80], [85], 5));

    def testAlertMultiIpLogins(self):
        self.assertTrue(main.alertMultiIpLogins([(0,"A"),(2,"B"),(4,"C"),(6,"A"),(8,"B")], 60, 5));
        self.assertFalse(main.alertMultiIpLogins([(0,"A"),(2,"B"),(4,"B"),(6,"B"),(8,"A")], 60, 5));
        self.assertFalse(main.alertMultiIpLogins([(0,"A"),(2,"A"),(4,"A"),(6,"A"),(8,"A")], 60, 5));
        self.assertFalse(main.alertMultiIpLogins([(0,"A"),(2,"B"),(4,"C"),(6,"A")], 60, 5));
        self.assertTrue(main.alertMultiIpLogins([(0,"A"),(20,"B"),(40,"C"),(47,"A"),(60,"B")], 60, 5));
        self.assertFalse(main.alertMultiIpLogins([(0,"A"),(20,"B"),(40,"C"),(47,"A"),(61,"B")], 60, 5));
        self.assertFalse(main.alertMultiIpLogins([], 60, 5));
    
    def testParseLogs(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = directory + "/security.log";

            with open(filename, "w") as file:
                file.write("17:00:01 LOGIN_SUCCESS 192.168.1.5\n");
                file.write("17:00:02 LOGIN_FAILED 192.168.1.8\n");
                file.write("17:00:03 LOGIN_FAILED 192.168.1.8\n");
                file.write("INVALID LOG ENTRY\n");

            logData = main.parseLogs(filename);

            self.assertEqual(logData["totalLogins"], 3);
            self.assertEqual(logData["malformedLogin"], 1);
            self.assertEqual(logData["failed"], {"192.168.1.8": 2});
            self.assertEqual(logData["successful"], {"192.168.1.5": 1});
            self.assertEqual(logData["uniqueLogins"], ["192.168.1.5", "192.168.1.8"]);

    def testAnalyzeThreats(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = directory + "/security.log";

            with open(filename, "w") as file:
                file.write("17:00:01 LOGIN_FAILED 192.168.1.8\n");
                file.write("17:00:02 LOGIN_FAILED 192.168.1.8\n");
                file.write("17:00:03 LOGIN_FAILED 192.168.1.8\n");
                file.write("17:00:04 LOGIN_FAILED 192.168.1.8\n");
                file.write("17:00:05 LOGIN_FAILED 192.168.1.8\n");
                file.write("17:00:06 LOGIN_SUCCESS 192.168.1.8\n");

            logData = main.parseLogs(filename);
            report = main.analyzeThreats(logData, 5);
            self.assertEqual(report["totalLogins"], 6);
            self.assertEqual(report["failedLogins"], 5);
            self.assertEqual(report["successfulLogins"], 1);
            self.assertEqual(report["securityAlerts"], 1);
            self.assertEqual(report["potentialCompromises"], 1);
            self.assertEqual(report["CRITICAL"], 1);
            self.assertFalse(report["distributedAttack"]);
            self.assertEqual(report["threatReport"], {"192.168.1.8" : "CRITICAL"});

    def testInvalidIp(self):
        self.assertFalse(main.invalidIp("192.168.1.8"));
        self.assertTrue(main.invalidIp("256.168.1.8"));
        self.assertTrue(main.invalidIp("hello"));
        self.assertFalse(main.invalidIp("127.0.0.1"));
        self.assertFalse(main.invalidIp("2001:db8::1"));
        self.assertTrue(main.invalidIp("192.168.1"));
        self.assertTrue(main.invalidIp(""));


    def testParseSSHLog(self):
        self.assertEqual(main.parseSSHLog("Dec 29 17:00:01 server sshd[1234]: Failed password for root from 192.168.1.8 port 54321 ssh2"),("17:00:01", "LOGIN_FAILED", "192.168.1.8"));

        self.assertEqual(main.parseSSHLog("Dec 29 17:00:05 server sshd[1235]: Accepted password for admin from 192.168.1.5 port 54322 ssh2"), ("17:00:05", "LOGIN_SUCCESS", "192.168.1.5"));

        self.assertEqual(main.parseSSHLog("17:00:01 LOGIN_FAILED 192.168.1.8"),("17:00:01", "LOGIN_FAILED", "192.168.1.8"));

        self.assertIsNone(main.parseSSHLog("INVALID LOG"));
        self.assertIsNone(main.parseSSHLog(""));

    def testMixedLogs(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = directory + "/security.log";

            with open(filename, "w") as file:
                file.write("17:00:01 LOGIN_FAILED 192.168.1.8\n");
                file.write("Dec 29 17:00:02 server sshd[1234]: Failed password for root from 192.168.1.8 port 54321 ssh2\n");
                file.write("Dec 29 17:00:03 server sshd[1235]: Accepted password for admin from 192.168.1.5 port 54322 ssh2\n");
                file.write("17:00:04 LOGIN_FAILED 999.168.1.8\n");
                file.write("INVALID LOG\n");

            logData = main.parseLogs(filename);

            self.assertEqual(logData["totalLogins"], 3);
            self.assertEqual(logData["malformedLogin"], 2);
            self.assertEqual(logData["failed"], {"192.168.1.8": 2});
            self.assertEqual(logData["successful"], {"192.168.1.5": 1});
            self.assertEqual(logData["uniqueLogins"], ["192.168.1.8", "192.168.1.5"]);
        