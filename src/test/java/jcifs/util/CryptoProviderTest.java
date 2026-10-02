/*
 * Copyright 2026 Courville Software
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
package jcifs.util;

import static org.junit.Assert.*;

import java.lang.reflect.Field;
import java.security.Provider;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.Test;

import jcifs.CIFSUnsupportedCryptoException;

public class CryptoProviderTest {
    @Test
    public void concurrentColdAccessPublishesOneProvider() throws Exception {
        Field field = Crypto.class.getDeclaredField("provider");
        field.setAccessible(true);
        Object previous = field.get(null);
        ExecutorService workers = Executors.newFixedThreadPool(16);
        try {
            field.set(null, null);
            final CountDownLatch start = new CountDownLatch(1);
            List<Future<Provider>> results = new ArrayList<Future<Provider>>();
            for (int i = 0; i < 16; i++) {
                results.add(workers.submit(new java.util.concurrent.Callable<Provider>() {
                    @Override
                    public Provider call() throws Exception {
                        start.await();
                        return Crypto.getProvider();
                    }
                }));
            }
            start.countDown();
            Provider provider = results.get(0).get(10, TimeUnit.SECONDS);
            for (Future<Provider> result : results) assertSame(provider, result.get(10, TimeUnit.SECONDS));
            assertNotNull(provider.getService("MessageDigest", "MD4"));
            try {
                Crypto.initProvider(provider);
                fail("Reinitialization should still be rejected");
            } catch (CIFSUnsupportedCryptoException expected) { }
        } finally {
            workers.shutdownNow();
            assertTrue(workers.awaitTermination(5, TimeUnit.SECONDS));
            field.set(null, previous);
        }
    }
}
