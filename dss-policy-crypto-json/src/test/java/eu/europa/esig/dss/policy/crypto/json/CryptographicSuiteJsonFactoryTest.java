/**
 * DSS - Digital Signature Services
 * Copyright (C) 2015 European Commission, provided under the CEF programme
 * <p>
 * This file is part of the "DSS - Digital Signature Services" project.
 * <p>
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 * <p>
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 * <p>
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */
package eu.europa.esig.dss.policy.crypto.json;

import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.policy.crypto.CryptographicSuiteCatalogue;
import eu.europa.esig.dss.model.policy.crypto.CryptographicSuiteFactory;
import eu.europa.esig.dss.policy.crypto.json.v121.CryptographicSuiteJson121Factory;
import org.junit.jupiter.api.Test;

import java.util.Iterator;
import java.util.ServiceLoader;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CryptographicSuiteJsonFactoryTest {

    @Test
    void serviceLoaderTest() {
        FileDocument cryptoSuite = new FileDocument("src/test/resources/19312MachineReadable-fix.json");

        ServiceLoader<CryptographicSuiteFactory> loader = ServiceLoader.load(CryptographicSuiteFactory.class);
        Iterator<CryptographicSuiteFactory> factoryOptions = loader.iterator();

        CryptographicSuiteCatalogue cryptographicSuiteCatalogue = null;
        while (factoryOptions.hasNext()) {
            CryptographicSuiteFactory factory = factoryOptions.next();
            if (factory.isSupported(cryptoSuite)) {
                cryptographicSuiteCatalogue = factory.loadCryptographicSuite(cryptoSuite);
            }
        }
        assertNotNull(cryptographicSuiteCatalogue);
    }

    @Test
    void v211serviceLoaderTest() {
        FileDocument cryptoSuite = new FileDocument("src/test/resources/19312MachineReadable-v2.1.1.json");

        ServiceLoader<CryptographicSuiteFactory> loader = ServiceLoader.load(CryptographicSuiteFactory.class);
        Iterator<CryptographicSuiteFactory> factoryOptions = loader.iterator();

        CryptographicSuiteCatalogue cryptographicSuiteCatalogue = null;
        while (factoryOptions.hasNext()) {
            CryptographicSuiteFactory factory = factoryOptions.next();
            if (factory.isSupported(cryptoSuite)) {
                cryptographicSuiteCatalogue = factory.loadCryptographicSuite(cryptoSuite);
            }
        }
        assertNotNull(cryptographicSuiteCatalogue);

        assertTrue(new CryptographicSuiteJson121Factory().isSupported(cryptoSuite));
        assertFalse(new CryptographicSuiteJsonFactory().isSupported(cryptoSuite));
    }

    @Test
    void v221serviceLoaderTest() {
        FileDocument cryptoSuite = new FileDocument("src/test/resources/19312MachineReadable-v2.2.1.json");

        ServiceLoader<CryptographicSuiteFactory> loader = ServiceLoader.load(CryptographicSuiteFactory.class);
        Iterator<CryptographicSuiteFactory> factoryOptions = loader.iterator();

        CryptographicSuiteCatalogue cryptographicSuiteCatalogue = null;
        while (factoryOptions.hasNext()) {
            CryptographicSuiteFactory factory = factoryOptions.next();
            if (factory.isSupported(cryptoSuite)) {
                cryptographicSuiteCatalogue = factory.loadCryptographicSuite(cryptoSuite);
            }
        }
        assertNotNull(cryptographicSuiteCatalogue);

        assertFalse(new CryptographicSuiteJson121Factory().isSupported(cryptoSuite));
        assertTrue(new CryptographicSuiteJsonFactory().isSupported(cryptoSuite));
    }

    @Test
    void serviceLoaderDefaultTest() {
        ServiceLoader<CryptographicSuiteFactory> loader = ServiceLoader.load(CryptographicSuiteFactory.class);
        Iterator<CryptographicSuiteFactory> factoryOptions = loader.iterator();

        CryptographicSuiteCatalogue cryptographicSuiteCatalogue = null;
        if (factoryOptions.hasNext()) {
            CryptographicSuiteFactory factory = factoryOptions.next();
            cryptographicSuiteCatalogue = factory.loadDefaultCryptographicSuite();
        }
        assertNotNull(cryptographicSuiteCatalogue);
    }

}
