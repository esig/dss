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
package eu.europa.esig.dss.policy.crypto.json.v121;

import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.policy.crypto.json.CryptographicSuiteJsonFactory;

import java.io.InputStream;
import java.util.List;

/**
 * Implementation of a cryptographic suite using JSON schema defined in ETSI TS 119 322 v1.2.1.
 *
 */
public class CryptographicSuiteJson121Factory extends CryptographicSuiteJsonFactory {

    /**
     * Default constructor
     */
    public CryptographicSuiteJson121Factory() {
        // empty
    }

    @Override
    public boolean isSupported(DSSDocument cryptographicSuiteDocument) {
        try (InputStream is = cryptographicSuiteDocument.openStream()) {
            List<String> errors = CryptographicSuiteJson121Utils.getInstance().validateAgainstSchema(is);
            return errors == null || errors.isEmpty();
        } catch (Exception e) {
            return false;
        }
    }

}
