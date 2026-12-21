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
package eu.europa.esig.dss.jaxb.parsers;

import eu.europa.esig.dss.enumerations.SignatureAlgorithm;

/**
 * Parses the {@code SignatureAlgorithm}
 */
public class SignatureAlgorithmParser {

	/**
	 * Default constructor
	 */
	private SignatureAlgorithmParser() {
		// empty
	}

	/**
	 * Parses the value and returns {@code SignatureAlgorithm}
	 *
	 * @param v {@link String} to parse
	 * @return {@link SignatureAlgorithm}
	 */
	public static SignatureAlgorithm parse(String v) {
		if (v != null) {
			return SignatureAlgorithm.forJAVA(v);
		}
		return null;
	}

	/**
	 * Gets a text name of the value
	 *
	 * @param v {@link SignatureAlgorithm}
	 * @return {@link String}
	 */
	public static String print(SignatureAlgorithm v) {
		if (v != null) {
			return v.getJCEId();
		}
		return null;
	}

}
