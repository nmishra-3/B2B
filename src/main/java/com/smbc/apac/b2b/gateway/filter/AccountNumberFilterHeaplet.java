package com.smbc.apac.b2b.gateway.filter;

import org.forgerock.openig.heap.GenericHeaplet;
import org.forgerock.openig.heap.HeapException;

/**
 * Heaplet for {@link AccountNumberFilter}. Registered in a route's heap so the
 * filter can be referenced by name. The filter has no JSON-injected config
 * today, but the heaplet exists for convention and so future configuration
 * (e.g. configurable upstream field path) can be added without breaking the
 * route contract.
 *
 * Example route heap entry:
 *
 *   {
 *     "name": "apac-b2b-account-number-filter",
 *     "type": "com.smbc.apac.b2b.gateway.filter.AccountNumberFilterHeaplet"
 *   }
 */
public final class AccountNumberFilterHeaplet extends GenericHeaplet {

    @Override
    public Object create() throws HeapException {
        return new AccountNumberFilter();
    }
}
