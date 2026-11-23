import unittest

import interview_alert as ia
from test_email_digest import msg


def fresh_state():
    return {'last_check': None, 'alerted_ids': [], 'applied_domains': [], 'applied_names': []}


class DetectionTests(unittest.TestCase):
    def test_interview_replies_detected(self):
        self.assertTrue(ia.is_interview_reply(msg('Sam <sam@acme.com>', 'Interview request - SOC Analyst')))
        self.assertTrue(ia.is_interview_reply(msg('Sam <sam@acme.com>', 'Next steps', 'We would like to speak with you this week')))

    def test_confirmations_and_newsletters_ignored(self):
        self.assertFalse(ia.is_interview_reply(msg('HR <hr@acme.com>', 'Thanks for applying', 'Our team will schedule an interview if...')))
        self.assertFalse(ia.is_interview_reply(msg('Jobright <a@jobright.ai>', 'Interview at Acme?', 'job matches')))
        self.assertFalse(ia.is_interview_reply(msg('Coach <c@prep.com>', '10 interview tips for you')))
        self.assertFalse(ia.is_interview_reply(msg('Ann <ann@example.com>', 'Lunch?')))


class RunCheckTests(unittest.TestCase):
    def run_check(self, state, messages):
        shown = []
        calls = []

        def scan(query):
            calls.append(query)
            return messages

        alerts = ia.run_check(scan, state, popup=shown.append, now=1_800_000_000)
        return alerts, shown, calls

    def test_no_match_is_silent(self):
        alerts, shown, _ = self.run_check(fresh_state(), [msg('Ann <ann@example.com>', 'Lunch?')])
        self.assertEqual((alerts, shown), ([], []))

    def test_alert_once_and_only_since_last_check(self):
        state = fresh_state()
        m = msg('Sam <sam@acme.com>', 'Phone screen invitation', mid='42')
        _, shown, calls = self.run_check(state, [m])
        self.assertEqual(len(shown), 1)
        self.assertIn('Sam', shown[0])
        self.assertIn('after:', calls[-1])
        _, shown, calls = self.run_check(state, [m])
        self.assertEqual(shown, [])
        self.assertIn(f"after:{1_800_000_000 - 3600}", calls[-1])

    def test_flagged_mail_from_applied_company_alerts_without_opening(self):
        state = fresh_state()
        confirm = msg('Acme Careers <jobs@acme.com>', 'Thank you for applying', 'We received your application', mid='1')
        spam = msg('Acme Careers <hr@acme.com>', 'Re: your application', 'urgent verify your account password',
                   headers={'authentication-results': ['spf=fail; dkim=fail; dmarc=fail']}, mid='2')
        stranger = msg('Bob <bob@random.xyz>', 'Re: you', 'urgent verify your account password',
                       headers={'authentication-results': ['spf=fail; dkim=fail; dmarc=fail']}, mid='3')
        ia.learn_applications([confirm], state)
        self.assertEqual(state['applied_domains'], ['acme.com'])
        li = msg('LinkedIn <jobs-noreply@linkedin.com>', 'Your application was sent to Acme', mid='9')
        ia.learn_applications([li], state)
        self.assertNotIn('linkedin', state['applied_names'])
        alerts = ia.find_alerts([spam, stranger], state)
        self.assertEqual([(k, m['id']) for k, m in alerts], [('flagged', '2')])


if __name__ == '__main__':
    unittest.main()
