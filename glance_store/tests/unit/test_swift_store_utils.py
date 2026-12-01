# Copyright 2014 OpenStack Foundation
# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

import fixtures

from glance_store._drivers.swift import utils as sutils
from glance_store import exceptions
from glance_store.tests import base


class TestSwiftParams(base.StoreBaseTest):

    def setUp(self):
        super(TestSwiftParams, self).setUp()
        conf_file = "glance-swift.conf"
        test_dir = self.useFixture(fixtures.TempDir()).path
        self.swift_config_file = self.copy_data_file(conf_file, test_dir)
        self.config(swift_store_config_file=self.swift_config_file)

    def test_multiple_swift_account_enabled(self):
        self.config(swift_store_config_file="glance-swift.conf")
        self.assertTrue(
            sutils.is_multiple_swift_store_accounts_enabled(self.conf))

    def test_multiple_swift_account_disabled(self):
        self.config(swift_store_config_file=None)
        self.assertFalse(
            sutils.is_multiple_swift_store_accounts_enabled(self.conf))

    def test_swift_config_file_doesnt_exist(self):
        self.config(swift_store_config_file='fake-file.conf')
        self.assertRaises(exceptions.BadStoreConfiguration,
                          sutils.SwiftParams, self.conf)

    def test_swift_config_uses_default_values_multiple_account_disabled(self):
        default_user = 'user_default'
        default_key = 'key_default'
        default_auth_address = 'auth@default.com'
        default_account_reference = 'ref_default'
        conf = {'swift_store_config_file': None,
                'swift_store_user': default_user,
                'swift_store_key': default_key,
                'swift_store_auth_address': default_auth_address,
                'default_swift_reference': default_account_reference}
        self.config(**conf)
        swift_params = sutils.SwiftParams(self.conf).params
        self.assertEqual(1, len(swift_params.keys()))
        self.assertEqual(default_user,
                         swift_params[default_account_reference]['user']
                         )
        self.assertEqual(default_key,
                         swift_params[default_account_reference]['key']
                         )
        self.assertEqual(default_auth_address,
                         swift_params[default_account_reference]
                         ['auth_address']
                         )

    def test_swift_store_config_validates_for_creds_auth_address(self):
        swift_params = sutils.SwiftParams(self.conf).params
        self.assertEqual('tenant:user1',
                         swift_params['ref1']['user']
                         )
        self.assertEqual('key1',
                         swift_params['ref1']['key']
                         )
        self.assertEqual('example.com',
                         swift_params['ref1']['auth_address'])
        self.assertEqual('user2',
                         swift_params['ref2']['user'])
        self.assertEqual('key2',
                         swift_params['ref2']['key'])
        self.assertEqual('http://example.com',
                         swift_params['ref2']['auth_address']
                         )

    def test_swift_store_config_validates_quotes_removal(self):
        swift_params = sutils.SwiftParams(self.conf).params
        self.assertEqual('user3',
                         swift_params['ref3']['user']
                         )
        self.assertEqual('key3',
                         swift_params['ref3']['key']
                         )
        self.assertEqual('http://example.com',
                         swift_params['ref3']['auth_address']
                         )

    def test_swift_store_config_without_domain(self):
        swift_params = sutils.SwiftParams(self.conf).params
        self.assertEqual('default', swift_params['ref1']['project_domain_id'])
        self.assertIsNone(swift_params['ref1']['project_domain_name'])
        self.assertEqual('default', swift_params['ref1']['user_domain_id'])
        self.assertIsNone(swift_params['ref1']['user_domain_name'])

    def test_swift_store_config_with_domain_ids(self):
        swift_params = sutils.SwiftParams(self.conf).params
        self.assertEqual('projdomainid',
                         swift_params['ref4']['project_domain_id'])
        self.assertIsNone(swift_params['ref4']['project_domain_name'])
        self.assertEqual('userdomainid',
                         swift_params['ref4']['user_domain_id'])
        self.assertIsNone(swift_params['ref4']['user_domain_name'])

    def test_swift_store_config_with_domain_names(self):
        swift_params = sutils.SwiftParams(self.conf).params
        self.assertIsNone(swift_params['ref5']['project_domain_id'])
        self.assertEqual('projdomain',
                         swift_params['ref5']['project_domain_name'])
        self.assertIsNone(swift_params['ref5']['user_domain_id'])
        self.assertEqual('userdomain',
                         swift_params['ref5']['user_domain_name'])

    def test_swift_store_config_with_application_credentials(self):
        swift_params = sutils.SwiftParams(self.conf).params
        self.assertEqual('app-cred-id-123',
                         swift_params['ref6']['application_credential_id'])
        self.assertEqual('app-cred-secret-456',
                         swift_params['ref6']['application_credential_secret'])
        self.assertEqual('https://example.com',
                         swift_params['ref6']['auth_address'])
        self.assertIsNone(swift_params['ref6'].get('user'))
        self.assertIsNone(swift_params['ref6'].get('key'))

    def test_swift_store_config_with_application_credentials_and_domains(self):
        swift_params = sutils.SwiftParams(self.conf).params
        self.assertEqual('app-cred-id-789',
                         swift_params['ref7']['application_credential_id'])
        self.assertEqual('app-cred-secret-012',
                         swift_params['ref7']['application_credential_secret'])
        self.assertEqual('https://example.com',
                         swift_params['ref7']['auth_address'])
        self.assertEqual('userdomainid',
                         swift_params['ref7']['user_domain_id'])
        self.assertEqual('projdomainid',
                         swift_params['ref7']['project_domain_id'])
        self.assertIsNone(swift_params['ref7'].get('user'))
        self.assertIsNone(swift_params['ref7'].get('key'))


class TestIsValidSwiftAuthAddress(base.StoreBaseTest):

    def setUp(self):
        super(TestIsValidSwiftAuthAddress, self).setUp()
        conf_file = "glance-swift.conf"
        test_dir = self.useFixture(fixtures.TempDir()).path
        self.swift_config_file = self.copy_data_file(conf_file, test_dir)
        self.config(swift_store_config_file=self.swift_config_file)

    def test_matches_configured_reference(self):
        # ref6 in the fixture config has auth_address=https://example.com
        self.assertTrue(
            sutils.is_valid_swift_auth_address(
                'https://example.com', self.conf))

    def test_matches_with_trailing_slash(self):
        self.assertTrue(
            sutils.is_valid_swift_auth_address(
                'https://example.com/', self.conf))

    def test_matches_non_default_reference(self):
        # store_2 is not the default_swift_reference, but is still one
        # of the deployment's own configured/trusted references.
        self.assertTrue(
            sutils.is_valid_swift_auth_address(
                'https://localhost:8080', self.conf))

    def test_rejects_untrusted_url(self):
        self.assertFalse(
            sutils.is_valid_swift_auth_address(
                'https://evil.example.com', self.conf))

    def test_rejects_empty_url(self):
        self.assertFalse(
            sutils.is_valid_swift_auth_address(None, self.conf))
        self.assertFalse(
            sutils.is_valid_swift_auth_address('', self.conf))

    def test_single_account_mode_matches_configured_auth_address(self):
        conf = {'swift_store_config_file': None,
                'swift_store_user': 'user_default',
                'swift_store_key': 'key_default',
                'swift_store_auth_address': 'https://auth.example.com/v3'}
        self.config(**conf)
        self.assertTrue(
            sutils.is_valid_swift_auth_address(
                'https://auth.example.com/v3', self.conf))
        self.assertFalse(
            sutils.is_valid_swift_auth_address(
                'https://evil.example.com', self.conf))


class TestSwiftConfigParser(base.StoreBaseTest):

    def setUp(self):
        super(TestSwiftConfigParser, self).setUp()
        self.method = sutils.SwiftConfigParser._process_quotes

    def test_quotes_processor(self):
        self.assertEqual('user', self.method('user'))
        self.assertEqual('user', self.method('"user"'))
        self.assertEqual("user", self.method("'user'"))
        self.assertEqual("user'", self.method("user'"))
        self.assertEqual('user"', self.method('user"'))

    def test_quotes_processor_negative(self):
        negative_values = [
            '\'user"', '"user\'', '\'user', '"user\'',
            "'user", '"user', '"', "'",
        ]
        for value in negative_values:
            self.assertRaises(ValueError, self.method, value)
