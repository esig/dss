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
package eu.europa.esig.dss.cbades.cbor;

import eu.europa.ec.digit.cddl4j.cbor.CBOR;
import eu.europa.ec.digit.cddl4j.cbor.CBORTags;
import eu.europa.ec.digit.cddl4j.cbor.CBORValue;

import java.util.Date;

/**
 * Factory to create a {@code eu.europa.ec.digit.cddl4j.cbor.CBORValue} from a value
 *
 */
public class CBORValueFactory {

    /**
     * Default constructor
     */
    private CBORValueFactory() {
        // empty
    }

    /**
     * This method coverts the given object to a CBORValue instance, corresponding to the object's format
     *
     * @param object to be converted
     * @return {@link CBORValue}
     */
    public static CBORValue toCBORValue(Object object) {
        if (object instanceof CBORObject) {
            // TODO : remove condition after DSS 6.6.
            return ((CBORObject) object).toCBORValue();
        } else if (object instanceof Date) {
            return CBORTags.tdate(((Date) object).toInstant());
        }
        return CBOR.value(object);
    }

}
