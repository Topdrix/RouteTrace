import hashlib
import unittest
from unittest.mock import patch


class FakeCursor:
    def __init__(self, fetchone_result=None):
        self.fetchone_result = fetchone_result
        self.executed = []

    def execute(self, query, params=None):
        self.executed.append((query, params))

    def fetchone(self):
        return self.fetchone_result

    def close(self):
        pass


class FakeConnection:
    def __init__(self, fetchone_result=None):
        self.fake_cursor = FakeCursor(fetchone_result)
        self.committed = False
        self.rolled_back = False

    def cursor(self, *_, **__):
        return self.fake_cursor

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True

    def close(self):
        pass


class EmailVerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg2

        cls.connection_patch = patch(
            'psycopg2.connect',
            return_value=FakeConnection(),
        )
        cls.connection_patch.start()
        import app
        cls.app_module = app

    @classmethod
    def tearDownClass(cls):
        cls.connection_patch.stop()

    def setUp(self):
        self.app_module.app.config.update(TESTING=True)
        self.client = self.app_module.app.test_client()

    def csrf_token(self, path):
        self.client.get(path)
        with self.client.session_transaction() as current_session:
            return current_session['csrf_token']

    def test_registration_creates_unverified_user_and_emails_token(self):
        csrf_token = self.csrf_token('/register')
        connection = FakeConnection((23,))
        with patch.object(
            self.app_module,
            'get_db_connection',
            return_value=connection,
        ):
            with patch.object(self.app_module, 'send_verification_email') as send_email:
                response = self.client.post(
                    '/register',
                    data={
                        'csrf_token': csrf_token,
                        'username': 'new-person',
                        'email': 'new@example.com',
                        'password': 'password123',
                        'confirm_password': 'password123',
                    },
                )

        self.assertEqual(response.status_code, 302)
        self.assertIn('email_verified', connection.fake_cursor.executed[0][0])
        token_hash = connection.fake_cursor.executed[1][1][1]
        email, token = send_email.call_args.args
        self.assertEqual(email, 'new@example.com')
        self.assertEqual(token_hash, hashlib.sha256(token.encode('utf-8')).hexdigest())
        self.assertTrue(connection.committed)

    def test_unverified_user_cannot_log_in(self):
        csrf_token = self.csrf_token('/login')
        connection = FakeConnection(
            {
                'id': 7,
                'username': 'person',
                'password_hash': 'hashed-password',
                'email_verified': False,
            }
        )
        with patch.object(
            self.app_module,
            'get_db_connection',
            return_value=connection,
        ):
            with patch.object(
                self.app_module,
                'check_password_hash',
                return_value=True,
            ):
                response = self.client.post(
                    '/login',
                    data={
                        'csrf_token': csrf_token,
                        'identifier': 'person',
                        'password': 'password123',
                    },
                )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Please verify your email', response.data)
        with self.client.session_transaction() as current_session:
            self.assertNotIn('user_id', current_session)

    def test_confirmation_requires_post_and_consumes_hashed_token(self):
        response = self.client.get('/verify/one-time-token')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'method="POST"', response.data)

        with self.client.session_transaction() as current_session:
            csrf_token = current_session['csrf_token']
        connection = FakeConnection((23,))
        with patch.object(
            self.app_module,
            'get_db_connection',
            return_value=connection,
        ):
            response = self.client.post(
                '/verify/one-time-token',
                data={'csrf_token': csrf_token},
            )

        self.assertEqual(response.status_code, 302)
        delete_query, delete_params = connection.fake_cursor.executed[0]
        self.assertIn('DELETE FROM email_verification', delete_query)
        self.assertEqual(
            delete_params[0],
            hashlib.sha256(b'one-time-token').hexdigest(),
        )
        self.assertIn(
            'UPDATE "user" SET email_verified = TRUE',
            connection.fake_cursor.executed[1][0],
        )
        self.assertTrue(connection.committed)

    def test_dashboard_post_requires_csrf(self):
        with self.client.session_transaction() as current_session:
            current_session['user_id'] = 7
            current_session['username'] = 'person'

        response = self.client.post('/dashboard', data={'target': 'example.com'})

        self.assertEqual(response.status_code, 400)

    def test_admin_login_is_disabled_until_password_is_configured(self):
        with patch.object(self.app_module, 'ADMIN_PASSWORD', ''):
            response = self.client.post(
                '/admin/login',
                data={
                    'csrf_token': self.csrf_token('/admin/login'),
                    'username': 'admin',
                    'password': 'anything',
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Admin access is not configured', response.data)


if __name__ == '__main__':
    unittest.main()
