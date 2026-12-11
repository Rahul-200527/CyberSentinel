import unittest
from unittest.mock import patch
import collect

class CollectorTests(unittest.TestCase):
    def test_ssh(self):
        self.assertEqual(collect.ssh_event('Failed password for invalid user admin from 192.0.2.1'), 'ssh_failed')
        self.assertEqual(collect.ssh_event('Invalid user admin from 192.0.2.1'), 'ssh_invalid_user')
        self.assertEqual(collect.ssh_event('Accepted publickey for ubuntu from 192.0.2.1'), 'ssh_accepted')
        self.assertIsNone(collect.ssh_event('Connection closed'))
    def test_apache(self):
        line='192.0.2.1 - - [11/Dec/2026:12:00:00 +0000] "GET /private HTTP/1.1" 404 10 "-" "agent"'
        self.assertEqual(collect.apache_event(line), {'time':'2026-12-11T12:00:00Z','type':'http_4xx','http_status':404})
        self.assertEqual(collect.apache_event(line.replace('404','503'))['type'], 'http_5xx')
        self.assertIsNone(collect.apache_event(line.replace('404','200')))
        self.assertIsNone(collect.apache_event('invalid'))
    def test_bounded_sample(self):
        now=1796990400
        event={'time':collect.stamp(now-1),'type':'ssh_failed','http_status':None}
        old={**event,'time':collect.stamp(now-90000)}
        with patch.object(collect,'resources',return_value={}),patch.object(collect,'recent_ssh',return_value=([event]*60+[old],'sampled')),patch.object(collect,'recent_apache',return_value=([],'unavailable')),patch.object(collect.time,'time',return_value=now):
            result=collect.collect()
        self.assertEqual(result['counts']['ssh_failed'],60)
        self.assertEqual(len(result['events']),50)
        self.assertEqual(result['sources']['apache'],'unavailable')
if __name__=='__main__': unittest.main()
