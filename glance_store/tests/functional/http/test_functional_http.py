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

from glance_store._drivers import http
from glance_store import location
from glance_store.tests import base
from glance_store.tests.functional import tls


class TestHttpTLS13(tls.TLS13GetSizeMixin, base.StoreBaseTest):

    def setUp(self):
        super(TestHttpTLS13, self).setUp()

        self.config(stores=['http'], default_store='http')
        self.store = http.Store(self.conf)
        self.register_store_schemes(self.store, 'http')

        self.server, self.cert_path = tls.start_tls_server(self)

        self.config(https_insecure=False,
                    https_ca_certificates_file=self.cert_path)

    def test_get_over_tls_13(self):
        uri = self._image_uri()
        loc = location.get_location_from_uri(uri, conf=self.conf)

        image, size = self.store.get(loc)

        self.assertEqual(len(tls.IMAGE_BITS), size)
        self.assertEqual(tls.IMAGE_BITS, b''.join(image))
        self.assertEqual(tls.EXPECTED_TLS_VERSION, self.server.tls_version)
        self.assertEqual(self.cert_path, self.store.session.verify)

    def get_size_over_tls(self):
        uri = self._image_uri()
        loc = location.get_location_from_uri(uri, conf=self.conf)
        return self.store.get_size(loc)

    def _image_uri(self):
        host, port = self.server.server_address
        return 'https://%s:%s/image' % (host, port)
