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
package eu.europa.esig.cbades;

import eu.europa.esig.cbor.CBORSchemaAbstractUtils;

/**
 * Utility class for verification of ETSI TS 119 152-1 CB-AdES signature structure
 *
 */
public class CBAdESSchemaUtils extends CBORSchemaAbstractUtils {

    /** The ETSI TS 119 152-1 CB-AdES schema URI */
    private static final String CB_AdES_SCHEMA_LOCATION = "/schema/19152-cborSchema.cddl";

    /** COSE_Messages element name, starting element for a COSE signature validation */
    public static final String COSE_MESSAGES = "COSE_Messages";

    /** COSE_Countersignature_start element name, starting element for a COSE counter signature validation */
    public static final String COSE_COUNTER_SIGNATURE = "COSE_Countersignature_start";

    /** Singleton instance */
    private static CBAdESSchemaUtils singleton;

    /**
     * Singleton
     */
    private CBAdESSchemaUtils() {
        // empty
    }

    /**
     * Returns instance of {@code CBAdESSchemaUtils}
     *
     * @return {@link CBAdESSchemaUtils}
     */
    public static CBAdESSchemaUtils getInstance() {
        if (singleton == null) {
            singleton = new CBAdESSchemaUtils();
        }
        return singleton;
    }

    @Override
    public String getSchemaLocation() {
        return CB_AdES_SCHEMA_LOCATION;
    }

}
