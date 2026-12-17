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
package eu.europa.esig.dss.jades.signature.clearetsiu;

import eu.europa.esig.dss.jades.DSSJsonUtils;
import eu.europa.esig.dss.jades.JAdESHeaderParameterNames;
import eu.europa.esig.dss.jades.JAdESSignatureParameters;
import eu.europa.esig.dss.jades.JWSConstants;
import eu.europa.esig.dss.jades.signature.JAdESLevelLTAFlattenedSerializationTest;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.spi.validation.ValidationContext;
import eu.europa.esig.dss.spi.validation.analyzer.DocumentAnalyzer;
import eu.europa.esig.dss.spi.x509.tsp.TimestampToken;
import eu.europa.esig.dss.utils.Utils;
import eu.europa.esig.dss.validation.timestamp.DetachedTimestampAnalyzer;
import org.jose4j.json.JsonUtil;
import org.jose4j.lang.JoseException;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class JAdESLevelLTAClearEtsiUTest extends JAdESLevelLTAFlattenedSerializationTest {

    @Override
    protected JAdESSignatureParameters getSignatureParameters() {
        JAdESSignatureParameters signatureParameters = super.getSignatureParameters();
        signatureParameters.setBase64UrlEncodedEtsiUComponents(false);
        return signatureParameters;
    }

    @Override
    @SuppressWarnings("unchecked")
    protected void onDocumentSigned(byte[] byteArray) {
        assertTrue(DSSJsonUtils.isJsonDocument(new InMemoryDocument(byteArray)));
        try {
            Map<String, Object> rootStructure = JsonUtil.parseJson(new String(byteArray));

            String firstEntryName = rootStructure.keySet().iterator().next();
            assertEquals(JWSConstants.PAYLOAD, firstEntryName);

            String payload = (String) rootStructure.get(firstEntryName);
            assertNotNull(payload);
            assertTrue(Utils.isArrayNotEmpty(DSSJsonUtils.fromBase64Url(payload)));

            String header = (String) rootStructure.get(JWSConstants.PROTECTED);
            assertNotNull(header);
            assertTrue(Utils.isArrayNotEmpty(DSSJsonUtils.fromBase64Url(header)));

            String signatureValue = (String) rootStructure.get(JWSConstants.SIGNATURE);
            assertNotNull(signatureValue);
            assertTrue(Utils.isArrayNotEmpty(DSSJsonUtils.fromBase64Url(signatureValue)));

            Map<String, Object> unprotected = (Map<String, Object>) rootStructure.get(JWSConstants.HEADER);
            assertTrue(Utils.isMapNotEmpty(unprotected));

            List<Object> unsignedProperties = (List<Object>) unprotected.get(JAdESHeaderParameterNames.ETSI_U);

            boolean xValsFound = false;
            boolean rValsFound = false;
            boolean arcTstFound = false;

            Object arcTstObject = null;
            String arcTstValue = null;

            for (Object property : unsignedProperties) {
                Map<?, ?> map = DSSJsonUtils.parseEtsiUComponent(property);
                List<?> xVals = (List<?>) map.get(JAdESHeaderParameterNames.X_VALS);
                if (xVals != null) {
                    xValsFound = true;
                }
                Map<?, ?> rVals = (Map<?, ?>) map.get(JAdESHeaderParameterNames.R_VALS);
                if (rVals != null) {
                    rValsFound = true;
                }
                Map<?, ?> arcTst = (Map<?, ?>) map.get(JAdESHeaderParameterNames.ARC_TST);
                if (arcTst != null) {
                    arcTstObject = property;

                    List<?> tstTokens = (List<?>) arcTst.get(JAdESHeaderParameterNames.TST_TOKENS);
                    assertEquals(1, tstTokens.size());

                    String canonAlg = (String) arcTst.get(JAdESHeaderParameterNames.CANON_ALG);
                    assertEquals("jcs", canonAlg); // default

                    Map<?, ?> tstToken = (Map<?, ?>) tstTokens.get(0);
                    arcTstValue = (String) tstToken.get(JAdESHeaderParameterNames.VAL);
                    assertNotNull(arcTstValue);
                    assertTrue(Utils.isBase64Encoded(arcTstValue));

                    arcTstFound = true;
                }
            }

            assertTrue(xValsFound);
            assertTrue(rValsFound);
            assertTrue(arcTstFound);
            assertNotNull(arcTstObject);
            assertNotNull(arcTstValue);

            DocumentAnalyzer tstAnalyzer = DetachedTimestampAnalyzer.fromDocument(new InMemoryDocument(Utils.fromBase64(arcTstValue)));
            tstAnalyzer.setCertificateVerifier(getOfflineCertificateVerifier());

            byte[] arcTstMessageImprint;
            try (ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
                baos.write(payload.getBytes(StandardCharsets.UTF_8));
                baos.write('.');
                baos.write(header.getBytes(StandardCharsets.UTF_8));
                baos.write('.');
                baos.write(signatureValue.getBytes(StandardCharsets.UTF_8));
                baos.write('.');
                for (Object etsiUMember : unsignedProperties) {
                    if (etsiUMember == arcTstObject) {
                        break; // arcTst reached
                    }
                    baos.write(DSSJsonUtils.canonicalizeJson(etsiUMember, "jcs"));
                }
                arcTstMessageImprint = baos.toByteArray();

            } catch (IOException e) {
                fail(e);
                return;
            }
            tstAnalyzer.setDetachedContents(Collections.singletonList(new InMemoryDocument(arcTstMessageImprint)));

            ValidationContext validationContext = tstAnalyzer.validate();
            assertEquals(0, validationContext.getProcessedSignatures().size());
            assertEquals(1, validationContext.getProcessedTimestamps().size());

            TimestampToken timestampToken = validationContext.getProcessedTimestamps().iterator().next();
            assertTrue(timestampToken.isMessageImprintDataFound());
            assertTrue(timestampToken.isMessageImprintDataIntact());
            assertTrue(timestampToken.isSignatureIntact());
            assertTrue(timestampToken.isValid());

        } catch (JoseException e) {
            fail("Unable to parse the signed file : " + e.getMessage());
        }

    }

}
