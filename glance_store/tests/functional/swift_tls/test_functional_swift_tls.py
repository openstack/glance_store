# Copyright 2026 Red Hat Inc.
# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS,
#    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#    See the License for the specific language governing permissions and
#    limitations under the License.

from glance_store._drivers.swift import store as swift_store
from glance_store import location
from glance_store.tests import base
from glance_store.tests.functional import tls


class _Context(object):

    def __init__(self, auth_token):
        self.auth_token = auth_token


class TestSwiftTLS13(tls.TLS13GetSizeMixin, base.StoreBaseTest):

    def setUp(self):
        super(TestSwiftTLS13, self).setUp()

        self.config(stores=['swift'], default_store='swift',
                    swift_store_multi_tenant=True,
                    swift_store_use_trusts=False,
                    swift_store_retry_get_count=0)
        self.server, self.cert_path = tls.start_tls_server(self)
        self.config(swift_store_auth_insecure=False,
                    swift_store_cacert=self.cert_path)

        self.store = swift_store.Store(self.conf)
        self.store.configure()
        self.register_store_schemes(self.store, 'swift')
        self.context = _Context('functional-test-token')
        self.assertEqual(self.cert_path, self.store.cacert)

    def test_get_over_tls_13(self):
        loc = location.get_location_from_uri(self._image_uri(),
                                             conf=self.conf)

        image, size = self.store.get(loc, context=self.context)

        self.assertEqual(len(tls.IMAGE_BITS), size)
        self.assertEqual(tls.IMAGE_BITS, b''.join(image))
        self.assertEqual(tls.EXPECTED_TLS_VERSION, self.server.tls_version)

    def get_size_over_tls(self):
        loc = location.get_location_from_uri(self._image_uri(),
                                             conf=self.conf)
        return self.store.get_size(loc, context=self.context)

    def _image_uri(self):
        host, port = self.server.server_address
        return 'swift+https://%s:%s/v1/AUTH_test/container/object' % (
            host, port)
