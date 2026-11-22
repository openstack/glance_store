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

from glance_store._drivers import s3
from glance_store import location
from glance_store.tests import base
from glance_store.tests.functional import tls


class TestS3TLS13(tls.TLS13GetSizeMixin, base.StoreBaseTest):

    def setUp(self):
        super(TestS3TLS13, self).setUp()

        self.config(stores=['s3'], default_store='s3')
        self.server, self.cert_path = tls.start_tls_server(self)
        self.config(s3_store_host=self._s3_endpoint(),
                    s3_store_bucket_url_format='path',
                    s3_store_access_key='functional-test-access-key',
                    s3_store_secret_key='functional-test-secret-key',
                    s3_store_bucket='glance',
                    s3_store_cacert=self.cert_path)

        self.store = s3.Store(self.conf)
        self.store.configure()
        self.register_store_schemes(self.store, 's3')

    def test_get_over_tls_13(self):
        loc = location.get_location_from_uri(self._image_uri(),
                                             conf=self.conf)

        image, size = self.store.get(loc)

        self.assertEqual(len(tls.IMAGE_BITS), size)
        self.assertEqual(tls.IMAGE_BITS, b''.join(image))
        self.assertEqual(tls.EXPECTED_TLS_VERSION, self.server.tls_version)

    def get_size_over_tls(self):
        loc = location.get_location_from_uri(self._image_uri(),
                                             conf=self.conf)
        return self.store.get_size(loc)

    def _s3_endpoint(self):
        host, port = self.server.server_address
        return 'https://%s:%s' % (host, port)

    def _image_uri(self):
        host, port = self.server.server_address
        return 's3+https://%s:%s/glance/object' % (host, port)
