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

# Re-export the TLS test classes so functional-tls can discover them.
from glance_store.tests.functional.cinder_tls import test_functional_cinder_tls
from glance_store.tests.functional.http import test_functional_http
from glance_store.tests.functional.s3_tls import test_functional_s3_tls
from glance_store.tests.functional.swift_tls import test_functional_swift_tls


TestCinderTLS13 = test_functional_cinder_tls.TestCinderTLS13
TestHttpTLS13 = test_functional_http.TestHttpTLS13
TestS3TLS13 = test_functional_s3_tls.TestS3TLS13
TestSwiftTLS13 = test_functional_swift_tls.TestSwiftTLS13
