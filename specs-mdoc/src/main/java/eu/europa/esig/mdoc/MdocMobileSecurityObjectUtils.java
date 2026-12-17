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
 * Utility class for verification of ISO/IEC 18013-5 MobileSecurityObjectBytes structure.
 * NOTE: The class expects {@code MobileSecurityObjectBytes = #6.24(bstr .cbor MobileSecurityObject)} as the input,
 *       unless overwritten.
 *
 */
public class MdocMobileSecurityObjectUtils extends CBORSchemaAbstractUtils {

    /** The MobileSecurityObject schema URI */
    private static final String MSO_SCHEMA_LOCATION = "/schema/iso_180135_mso.cddl";

    /** Represents the MobileSecurityObject element name */
    public static final String MOBILE_SECURITY_OBJECT = "MobileSecurityObject";

    /** Represents the MobileSecurityObjectBytes element name */
    public static final String MOBILE_SECURITY_OBJECT_BYTES = "MobileSecurityObjectBytes";

    /** Singleton instance */
    private static MdocMobileSecurityObjectUtils singleton;

    /**
     * Singleton
     */
    private MdocMobileSecurityObjectUtils() {
        // empty
    }

    /**
     * Returns instance of {@code MdocMobileSecurityObjectUtils}
     *
     * @return {@link MdocMobileSecurityObjectUtils}
     */
    public static MdocMobileSecurityObjectUtils getInstance() {
        if (singleton == null) {
            singleton = new MdocMobileSecurityObjectUtils();
        }
        return singleton;
    }

    @Override
    public String getSchemaLocation() {
        return MSO_SCHEMA_LOCATION;
    }

}
