package com.smbc.apac.b2b.gateway.filter;

import org.forgerock.openig.heap.GenericHeaplet;
import org.forgerock.openig.heap.HeapException;


public final class AccountNumberFilterHeaplet extends GenericHeaplet {

    @Override
    public Object create() throws HeapException {
        return new AccountNumberFilter();
    }
}
