====================
Glance Store Library
====================

.. image:: https://governance.openstack.org/tc/badges/glance_store.svg

.. Change things from this point on

Glance's stores library

This library has been extracted from the Glance source code for the
specific use of the Glance and Glare projects.

The API it exposes is not stable, has some shortcomings, and is not a
general purpose interface. We would eventually like to change this,
but for now using this library outside of Glance or Glare will not be
supported by the core team.

* License: Apache License, Version 2.0
* Documentation: https://docs.openstack.org/glance_store/latest/
* Source: https://opendev.org/openstack/glance_store/
* Bugs: https://bugs.launchpad.net/glance-store
* Release notes: https://docs.openstack.org/releasenotes/glance_store/index.html
