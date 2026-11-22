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

import json

from glance_store._drivers.cinder import store as cinder_store
from glance_store import location
from glance_store.tests import base
from glance_store.tests.functional import tls


VOLUME_ID = 'f2b2cd7b-7d9e-4a7d-868f-8d0500416bb5'


class _CinderTLSRequestHandler(tls.TLSRequestHandler):

    def do_GET(self):
        volume = {
            'id': VOLUME_ID,
            'metadata': {'image_size': str(len(tls.IMAGE_BITS))},
            'size': 1,
        }
        body = json.dumps({'volume': volume}).encode()

        self._record_tls_version()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Context(object):

    def __init__(self):
        self.auth_token = 'functional-test-token'
        self.project_id = 'functional-test-project'
        self.service_catalog = []
        self.user_id = 'functional-test-user'

    def to_dict(self):
        return {'tenant': self.project_id}


class TestCinderTLS13(tls.TLS13GetSizeMixin, base.StoreBaseTest):

    def setUp(self):
        super(TestCinderTLS13, self).setUp()

        self.config(stores=['cinder'], default_store='cinder')
        self.server, self.cert_path = tls.start_tls_server(
            self, _CinderTLSRequestHandler)
        self.config(cinder_endpoint_template=self._cinder_endpoint(),
                    cinder_api_insecure=False,
                    cinder_ca_certificates_file=self.cert_path)

        cinder_store._reset_cinder_session()
        self.addCleanup(cinder_store._reset_cinder_session)

        self.store = cinder_store.Store(self.conf)
        self.store.configure()
        self.register_store_schemes(self.store, 'cinder')
        self.context = _Context()

    def get_size_over_tls(self):
        loc = location.get_location_from_uri('cinder://%s' % VOLUME_ID,
                                             conf=self.conf)
        return self.store.get_size(loc, context=self.context)

    def test_cinder_session_uses_ca_bundle(self):
        client = self.store.get_cinderclient(self.context)

        self.assertEqual(self.cert_path, client.client.session.verify)

    def _cinder_endpoint(self):
        host, port = self.server.server_address
        return 'https://%s:%s/v3' % (host, port)
