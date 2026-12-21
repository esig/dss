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
package eu.europa.esig.dss.model;

import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.stream.Stream;

class SignatureAlgorithmParameterizedTest {

    static Stream<SignatureAlgorithm> nonPQCAlgorithms() {
        return Stream.of(SignatureAlgorithm.values())
                .filter(signatureAlgorithm -> !signatureAlgorithm.isPQCAlgorithm());
    }


    @ParameterizedTest(name = "SignatureAlgorithm {index} : {0}")
	@MethodSource("nonPQCAlgorithms")
	void test(SignatureAlgorithm signatureAlgo) {
		SignatureAlgorithm retrieved = SignatureAlgorithm.getAlgorithm(signatureAlgo.getEncryptionAlgorithm(), signatureAlgo.getDigestAlgorithm());
		assertEquals(signatureAlgo, retrieved);
	}

	@ParameterizedTest(name = "SignatureAlgorithm {index} : {0}")
	@EnumSource(SignatureAlgorithm.class)
	void forJAVA(SignatureAlgorithm signatureAlgo) {
		assertEquals(signatureAlgo, SignatureAlgorithm.forJAVA(signatureAlgo.getJCEId()));
	}

}
