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
package eu.europa.esig.mdoc;

import eu.europa.esig.cbor.CBORSchemaAbstractUtils;

/**
 * Utility class for verification of ISO/IEC 18013-5 DeviceResponse structure
 *
 */
public class MdocDeviceResponseUtils extends CBORSchemaAbstractUtils {

    /** The ISO/IEC 18013-5 mdoc schema URI */
    private static final String MDOC_SCHEMA_LOCATION = "/schema/iso_180135_mdoc.cddl";

    /** Represents the DeviceResponse element name */
    public static final String DEVICE_RESPONSE = "DeviceResponse";

    /** Represents the Document element name */
    public static final String DOCUMENT = "Document";

    /** Represents the IssuerSigned element name */
    public static final String ISSUER_SIGNED = "IssuerSigned";

    /** Singleton instance */
    private static MdocDeviceResponseUtils singleton;

    /**
     * Singleton
     */
    private MdocDeviceResponseUtils() {
        // empty
    }

    /**
     * Returns instance of {@code MdocDeviceResponseUtils}
     *
     * @return {@link MdocDeviceResponseUtils}
     */
    public static MdocDeviceResponseUtils getInstance() {
        if (singleton == null) {
            singleton = new MdocDeviceResponseUtils();
        }
        return singleton;
    }

    @Override
    public String getSchemaLocation() {
        return MDOC_SCHEMA_LOCATION;
    }

}
