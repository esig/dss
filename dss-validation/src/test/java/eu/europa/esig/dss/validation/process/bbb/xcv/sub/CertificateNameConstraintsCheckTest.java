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
package eu.europa.esig.dss.validation.process.bbb.xcv.sub;

import eu.europa.esig.dss.detailedreport.jaxb.XmlConstraint;
import eu.europa.esig.dss.detailedreport.jaxb.XmlStatus;
import eu.europa.esig.dss.detailedreport.jaxb.XmlSubXCV;
import eu.europa.esig.dss.diagnostic.CertificateWrapper;
import eu.europa.esig.dss.diagnostic.jaxb.XmlCertificate;
import eu.europa.esig.dss.diagnostic.jaxb.XmlChainItem;
import eu.europa.esig.dss.diagnostic.jaxb.XmlDistinguishedName;
import eu.europa.esig.dss.diagnostic.jaxb.XmlGeneralName;
import eu.europa.esig.dss.diagnostic.jaxb.XmlGeneralSubtree;
import eu.europa.esig.dss.diagnostic.jaxb.XmlNameConstraints;
import eu.europa.esig.dss.diagnostic.jaxb.XmlSubjectAlternativeNames;
import eu.europa.esig.dss.enumerations.CertificateExtensionEnum;
import eu.europa.esig.dss.enumerations.GeneralNameType;
import eu.europa.esig.dss.enumerations.Level;
import eu.europa.esig.dss.policy.LevelConstraintWrapper;
import eu.europa.esig.dss.policy.jaxb.LevelConstraint;
import eu.europa.esig.dss.validation.process.bbb.AbstractTestCheck;
import eu.europa.esig.dss.validation.process.bbb.xcv.sub.checks.CertificateNameConstraintsCheck;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CertificateNameConstraintsCheckTest extends AbstractTestCheck {

    @Test
    void permittedSubtreesValid() {
        XmlCertificate root = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        root.setSelfSigned(true);
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void permittedSubtreesInvalid() {
        XmlCertificate root = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        root.setSelfSigned(true);
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Production Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void permittedSubtreesMissingAttribute() {
        XmlCertificate root = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        root.setSelfSigned(true);
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void permittedSubtreesValidCANotPresentCertExt() {
        XmlCertificate ca = certificateWithoutNameConstraints();
        XmlCertificate constrainedRoot = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        constrainedRoot.setSelfSigned(true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, constrainedRoot));
    }

    @Test
    void permittedSubtreesInvalidCANotPresentCertExt() {
        XmlCertificate ca = certificateWithoutNameConstraints();
        XmlCertificate root = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        root.setSelfSigned(true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Production Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void permittedSubtreesCADefinedValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesCADefinedInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree2,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesValidCAOverwrite() {
        XmlCertificate root = rootCertificate();
        root.getCertificateExtensions().addAll(certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true).getCertificateExtensions());
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void permittedSubtreesCARemoveIntermediateRDNInvalid() {
        XmlCertificate root = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        root.setSelfSigned(true);
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void permittedSubtreesValidCAAddProp() {
        XmlCertificate root = rootCertificate();
        root.getCertificateExtensions().addAll(certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true).getCertificateExtensions());
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "CN=Invalid,OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void multiplePermittedSubtreesValid() {
        XmlCertificate ca = certificateWithNameConstraints(constraints -> {
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree1,O=Test Certificates,C=US");
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree2,O=Test Certificates,C=US");
        });
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree2,O=Test Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void multiplePermittedSubtreesInvalid() {
        XmlCertificate ca = certificateWithNameConstraints(constraints -> {
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree1,O=Test Certificates,C=US");
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree2,O=Test Certificates,C=US");
        });
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree3,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void emptyPermittedSubtrees() {
        XmlCertificate ca = certificateWithEmptyNameConstraints();
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesEmptyCertDN() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        // An empty subject contains no directoryName to which the constraint can apply.
        assertEquals(XmlStatus.OK, executeCheck(certificateWithSubject(""), ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesLowercaseInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1,O=test certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesMissingAttribute() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesValidCANotPresentCertExt() {
        XmlCertificate ca = certificateWithoutNameConstraints();
        XmlCertificate root = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        root.setSelfSigned(true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Production Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void excludedSubtreesInvalidCANotPresentCertExt() {
        XmlCertificate ca = certificateWithoutNameConstraints();
        XmlCertificate root = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        root.setSelfSigned(true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void excludedSubtreesCADefinedValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesCADefinedInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesValidCAAdd() {
        XmlCertificate root = rootCertificate();
        root.getCertificateExtensions().addAll(certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false).getCertificateExtensions());
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Production Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void excludedSubtreesValidCAAddProp() {
        XmlCertificate root = rootCertificate();
        root.getCertificateExtensions().addAll(certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false).getCertificateExtensions());
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "CN=Invalid,OU=excludedSubtree1,O=Test Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void multipleExcludedSubtreesValid() {
        XmlCertificate ca = certificateWithNameConstraints(constraints -> {
            addExcluded(constraints, GeneralNameType.DIRECTORY_NAME, "OU=excludedSubtree1,O=Test Certificates,C=US");
            addExcluded(constraints, GeneralNameType.DIRECTORY_NAME, "OU=excludedSubtree2,O=Test Certificates,C=US");
        });
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree3,O=Test Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void multipleExcludedSubtreesInvalid() {
        XmlCertificate ca = certificateWithNameConstraints(constraints -> {
            addExcluded(constraints, GeneralNameType.DIRECTORY_NAME, "OU=excludedSubtree1,O=Test Certificates,C=US");
            addExcluded(constraints, GeneralNameType.DIRECTORY_NAME, "OU=excludedSubtree2,O=Test Certificates,C=US");
        });
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree2,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void emptyExcludedSubtrees() {
        XmlCertificate ca = certificateWithEmptyNameConstraints();
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesEmptyCertDN() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        assertEquals(XmlStatus.OK, executeCheck(certificateWithSubject(""), ca, rootCertificate()));
    }

    @Test
    void permittedAndExcludedSubtreesValid() {
        XmlCertificate ca = certificateWithNameConstraints(constraints -> {
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree1,O=Test Certificates,C=US");
            addExcluded(constraints, GeneralNameType.DIRECTORY_NAME, "OU=excludedSubtree1,O=Test Certificates,C=US");
        });
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedAndExcludedSubtreesInvalid() {
        XmlCertificate ca = certificateWithNameConstraints(constraints -> {
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree1,O=Test Certificates,C=US");
            addExcluded(constraints, GeneralNameType.DIRECTORY_NAME, "OU=excludedSubtree1,O=Test Certificates,C=US");
        });
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesSubAltNameValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US",
                subjectAlternativeName(GeneralNameType.DIRECTORY_NAME,
                        "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US"),
                subjectAlternativeName(GeneralNameType.DIRECTORY_NAME,
                        "CN=Valid DN nameConstraints EE Certificate Test2,OU=permittedSubtree1,O=Test Certificates,C=US"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesSubAltNameInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US",
                subjectAlternativeName(GeneralNameType.DIRECTORY_NAME,
                        "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US"),
                subjectAlternativeName(GeneralNameType.DIRECTORY_NAME,
                        "CN=Valid DN nameConstraints EE Certificate Test2,OU=permittedSubtree2,O=Test Certificates,C=US"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesSubAltNameValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US",
                subjectAlternativeName(GeneralNameType.DIRECTORY_NAME,
                        "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US"),
                subjectAlternativeName(GeneralNameType.DIRECTORY_NAME,
                        "CN=Valid DN nameConstraints EE Certificate Test2,OU=permittedSubtree2,O=Test Certificates,C=US"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesSubAltNameInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US",
                subjectAlternativeName(GeneralNameType.DIRECTORY_NAME,
                        "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US"),
                subjectAlternativeName(GeneralNameType.DIRECTORY_NAME,
                        "CN=Valid DN nameConstraints EE Certificate Test2,OU=excludedSubtree1,O=Test Certificates,C=US"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesSubAltNameWithNotRDNValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US",
                subjectAlternativeName(GeneralNameType.DIRECTORY_NAME,
                        "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US"),
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "endentity@test.com"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesSubAltNameWithNotRDNInvalidType() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US",
                subjectAlternativeName(GeneralNameType.OTHER_NAME,
                        "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US"),
                subjectAlternativeName(GeneralNameType.DIRECTORY_NAME,
                        "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree2,O=Test Certificates,C=US"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesWithEscapedChar() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1\\,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesWithEscapedChar() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1\\,O=Test Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesInvalidSubjectDNLeadingComma() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                ",CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesInvalidSubjectDNTrailingComma() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US,");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesInvalidSubjectDNLeadingComma() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                ",CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesInvalidSubjectDNTrailingComma() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=excludedSubtree1,O=Test Certificates,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1,O=Test Certificates,C=US,");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesEnrichInvalid() {
        XmlCertificate root = rootCertificate();
        root.getCertificateExtensions().addAll(certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates,C=US", true).getCertificateExtensions());
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree2,OU=permittedSubtree1,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Invalid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void permittedSubtreesConflictInvalid() {
        XmlCertificate root = certificateWithNameConstraints(constraints -> {
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree1,O=Test Certificates,C=US");
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree2,O=Test Certificates,C=US");
        });
        root.setSelfSigned(true);
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree2,O=Test Certificates,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Invalid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void permittedSubtreesEmptyDNValid() {
        XmlCertificate root = certificateWithNameConstraints(constraints -> {
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree1,O=Test Certificates,C=US");
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree2,O=Test Certificates,C=US");
        });
        root.setSelfSigned(true);
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree2,O=Test Certificates,C=US", true);
        assertEquals(XmlStatus.OK, executeCheck(certificateWithSubject(""), ca, root));
    }

    @Test
    void permittedSubtreeMissingRootRDNInvalid() {
        XmlCertificate ca = certificateWithoutNameConstraints();
        XmlCertificate root = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=permittedSubtree1,O=Test Certificates", true);
        root.setSelfSigned(true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void permittedSubtreesURIValid() {
        XmlCertificate root = rootCertificate();
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "www.upc.edu", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://www.upc.edu/"),
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://www.upc.edu/"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void permittedSubtreesURIInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "www.upc.edu", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://www.upc.edu/"),
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://www.upc2.es/"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesURIValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "www.upc.edu", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://www.upc2.es/"),
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://www.upc2.es/"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesURIInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "www.upc.edu", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://www.upc.edu/"),
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://www.upc.edu/"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesURIDomainValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, ".testcertificates.gov", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "http://testserver.testcertificates.gov/index.html"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesURIDomainInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, ".testcertificates.gov", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "http://testcertificates.gov/invalid.html"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesURIDomainWwwInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "www.testcertificates.gov", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "http://testcertificates.gov/invalid.html"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesURIDomainValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "invalidcertificates.gov", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "http://testserver.invalidcertificates.gov/index.html"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesURIDomainInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "invalidcertificates.gov", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "ftp://invalidcertificates.gov:21/test37/"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesURIMailInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "invalidcertificates.gov", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "ftp://user@invalidcertificates.gov:21/test37/"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesRFC822NameValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "testcertificates.gov", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "Test@testcertificates.gov"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesRFC822NameInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "testcertificates.gov", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "Test@mailserver.testcertificates.gov"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesRFC822NameDomainInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, ".testcertificates.gov", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "Test@testcertificates.gov"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesRFC822NameValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "testcertificates.gov", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "Test@mailserver.testcertificates.gov"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesRFC822NameInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "testcertificates.gov", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "Test@testcertificates.gov"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesDNSNameValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "testcertificates.gov", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "testserver.testcertificates.gov"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesDNSNameInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "testcertificates.gov", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "testserver.invalidcertificates.gov"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesDNSNameMixedInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "testcertificates.gov", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "mytestcertificates.gov"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesDNSNameValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "invalidcertificates.gov", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "testserver.testcertificates.gov"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesDNSNameInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "invalidcertificates.gov", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "invalidcertificates.gov"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesDNSNameUppercaseInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "invalidcertificates.gov", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "INVALIDcertificates.gov"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesDNAndRFC822NameInvalidDN() {
        XmlCertificate ca = certificateWithNameConstraints(constraints -> {
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree1,O=Test Certificates,C=US");
            addPermitted(constraints, GeneralNameType.RFC822_NAME, "testcertificates.gov");
        });
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=excludedSubtree1,O=Test Certificates,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "Test@invalidcertificates.gov"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesDNAndRFC822NameInvalidRFC822() {
        XmlCertificate ca = certificateWithNameConstraints(constraints -> {
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree1,O=Test Certificates,C=US");
            addPermitted(constraints, GeneralNameType.RFC822_NAME, "testcertificates.gov");
        });
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "Test@invalidcertificates.gov"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesDNAndRFC822NameValidRFC822Missed() {
        XmlCertificate ca = certificateWithNameConstraints(constraints -> {
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree1,O=Test Certificates,C=US");
            addPermitted(constraints, GeneralNameType.RFC822_NAME, "testcertificates.gov");
        });
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=Valid DN nameConstraints EE Certificate Test1,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesDNAndRFC822NameInvalidWithDNEmailAddress() {
        XmlCertificate ca = certificateWithNameConstraints(constraints -> {
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree1,O=Test Certificates,C=US");
            addPermitted(constraints, GeneralNameType.RFC822_NAME, "testcertificates.gov");
        });
        XmlCertificate signCertificate = certificateWithSubject(
                "1.2.840.113549.1.9.1=#1620546573743239454540696e76616c69646365727469666963617465732e676f76,CN=Invalid DN and RFC822 nameConstraints EE Certificate Test,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesDNAndExcludedRFC822NameInvalidWithDNEmailAddress() {
        XmlCertificate ca = certificateWithNameConstraints(constraints -> {
            addPermitted(constraints, GeneralNameType.DIRECTORY_NAME, "OU=permittedSubtree1,O=Test Certificates,C=US");
            addExcluded(constraints, GeneralNameType.RFC822_NAME, "testcertificates.gov");
        });
        XmlCertificate signCertificate = certificateWithSubject(
                "1.2.840.113549.1.9.1=#161d546573743239454540746573746365727469666963617465732e676f76,CN=Invalid DN and RFC822 nameConstraints EE Certificate Test,OU=permittedSubtree1,O=Test Certificates,C=US");
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesIPAddressValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.IP_ADDRESS, "#c0a80000ffffff00", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.IP_ADDRESS, "#c0a80005"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesIPAddressInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.IP_ADDRESS, "#c0a80000ffff00ff", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.IP_ADDRESS, "#c0a80005"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesIPAddressAllValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.IP_ADDRESS, "#0000000000000000", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.IP_ADDRESS, "#C0000200"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesIPAddressNoneInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.IP_ADDRESS, "#FFFFFFFFFFFFFFFF", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.IP_ADDRESS, "#C0000200"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesIPAddressNoneValid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.IP_ADDRESS, "#FFFFFFFFFFFFFFFF", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.IP_ADDRESS, "#C0000200"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void excludedSubtreesIPAddressAllInvalid() {
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.IP_ADDRESS, "#0000000000000000", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.IP_ADDRESS, "#C0000200"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, rootCertificate()));
    }

    @Test
    void permittedSubtreesRFC822NameIntersectValid() {
        XmlCertificate root = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, ".gov", true);
        root.setSelfSigned(true);
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, ".test.gov", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "Test@certificates.test.gov"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void permittedSubtreesRFC822NameIntersectInvalid() {
        XmlCertificate root = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, ".gov", true);
        root.setSelfSigned(true);
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, ".test.gov", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "Test@certificates.gov"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void excludedSubtreesRFC822NameUnionValid() {
        XmlCertificate root = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, ".gov", false);
        root.setSelfSigned(true);
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, ".test.gov", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "Test@certificates.test.eu"));
        assertEquals(XmlStatus.OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void excludedSubtreesRFC822NameUnionInvalid() {
        XmlCertificate root = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, ".gov", false);
        root.setSelfSigned(true);
        XmlCertificate ca = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, ".test.gov", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "Test@certificates.gov"));
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, ca, root));
    }

    @Test
    void excludedSubtreesDNSNameCaseInsensitiveInvalid() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "evil.com", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "EVIL.com"));

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void excludedSubtreesDNSNameCaseInsensitiveWWWInvalid() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "evil.com", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "www.EVIL.com"));

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedSubtreesDNSNameCaseInsensitiveValid() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "example.com", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "EXAMPLE.com"));

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedSubtreesDNSNameCaseInsensitiveWWWValid() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "example.com", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "www.EXAMPLE.com"));

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedSubtreesDirectoryNameDoesNotMatchNonTrailingRDNs() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "O=TrustedOrg,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "CN=x,O=TrustedOrg,C=US,O=Attacker,C=FR");

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void excludedSubtreesDirectoryNameCaseInsensitiveInvalid() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "O=TrustedOrg,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=x,O=trustedorg,C=US");

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedSubtreesDirectoryNameCaseInsensitiveValid() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "O=TrustedOrg,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=x,O=trustedorg,C=US");

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void excludedSubtreesRFC822NameMatchesDEREncodedSubjectEmailAddress() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "bank.com", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "1.2.840.113549.1.9.1=#160c63656f4062616e6b2e636f6d,CN=EE,O=Test,C=US");

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedSubtreesRFC822NameMatchesDEREncodedSubjectEmailAddress() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "bank.com", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "1.2.840.113549.1.9.1=#160c63656f4062616e6b2e636f6d,CN=EE,O=Test,C=US");

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void subjectEmailAddressIsNotUsedWhenSubjectAlternativeNameExistsWithoutRFC822Name() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "bank.com", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "1.2.840.113549.1.9.1=#160c63656f4062616e6b2e636f6d,CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "www.example.com"));

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void excludedSubtreesURIDomainIgnoresUserInfo() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER,
                "competitor.example", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://user@competitor.example/"));

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedSubtreesURIDomainDoesNotRemoveWwwFromConstraint() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER,
                "www.example.com", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://example.com/"));

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void excludedSubtreesURIDomainDoesNotRemoveWwwFromConstraint() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER,
                "www.competitor.example", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://competitor.example/"));

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void excludedSubtreesURIDomainMatchesTrailingDotHost() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER,
                "competitor.example", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://competitor.example./"));

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void excludedSubtreesRFC822NameRejectsMailboxDomain() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "bank.com", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "ceo@bank.com"));

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void excludedSubtreesRFC822NameRejectsMailboxWithTrailingDotDomain() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "bank.com", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "ceo@bank.com."));

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void excludedSubtreesRFC822NameRejectsMailboxWithExplicitDomain() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "bank.com", false);
        XmlCertificate signCertificate = certificateWithSubject("EMAILADDRESS=ceo@bank.com,CN=EE,O=Test,C=US");

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void excludedSubtreesRFC822NamePermittedMailboxWithExplicitDomain() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "bank.com", true);
        XmlCertificate signCertificate = certificateWithSubject("EMAILADDRESS=ceo@bank.com,CN=EE,O=Test,C=US");

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void constrainedURIWithoutFQDNHostIsRejected() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER,
                "example.com", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "mailto:user@example.com"));

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedURISubtreesIntersectCorrectly() {
        XmlCertificate rootCertificate = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER,
                ".example.com", true);
        rootCertificate.setSelfSigned(true);
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER,
                "www.example.com", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://www.example.com/"));

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate));
    }

    @Test
    void excludedURISubtreesUnionCorrectly() {
        XmlCertificate rootCertificate = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER,
                ".example.com", false);
        rootCertificate.setSelfSigned(true);
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER,
                "www.example.com", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://sub.example.com/"));

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate));
    }

    @Test
    void constrainedURIWithIPAddressHostIsRejected() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER,
                "example.com", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER, "https://192.0.2.1/"));

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedSubtreesEmptyIntersectionRemainsEmptyAfterFurtherConstraint() {
        XmlCertificate rootCertificate = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "a.example.com", true);
        rootCertificate.setSelfSigned(true);
        XmlCertificate firstCA = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "b.example.com", true);
        XmlCertificate secondCA = certificateWithNameConstraint(GeneralNameType.DNS_NAME, "example.com", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "www.example.com"));

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, secondCA, firstCA, rootCertificate));
    }

    @Test
    void nonDefaultNameConstraintDistancesAreRejected() {
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "www.example.com"));

        XmlCertificate minimumCA = certificateWithNameConstraints(constraints -> {
            XmlGeneralSubtree subtree = generalName(GeneralNameType.DNS_NAME, "example.com");
            subtree.setMinimum(BigInteger.ONE);
            constraints.getPermittedSubtrees().add(subtree);
        });
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, minimumCA, rootCertificate()));

        XmlCertificate maximumCA = certificateWithNameConstraints(constraints -> {
            XmlGeneralSubtree subtree = generalName(GeneralNameType.DNS_NAME, "example.com");
            subtree.setMaximum(BigInteger.ZERO);
            constraints.getPermittedSubtrees().add(subtree);
        });
        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, maximumCA, rootCertificate()));
    }

    @Test
    void permittedIPSubtreesAreIntersectedAsAddressRanges() {
        XmlCertificate broadPermittedCA = certificateWithNameConstraint(GeneralNameType.IP_ADDRESS,
                "#C0000200FFFFFF00", true); // 192.0.2.0/24
        XmlCertificate narrowPermittedCA = certificateWithNameConstraint(GeneralNameType.IP_ADDRESS,
                "#C0000280FFFFFF80", true); // 192.0.2.128/25

        XmlCertificate validCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.IP_ADDRESS, "#C00002C8")); // 192.0.2.200
        assertEquals(XmlStatus.OK, executeCheck(validCertificate, narrowPermittedCA,
                broadPermittedCA, rootCertificate()));

        XmlCertificate outsideNarrowRange = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.IP_ADDRESS, "#C0000210")); // 192.0.2.16
        assertEquals(XmlStatus.NOT_OK, executeCheck(outsideNarrowRange, narrowPermittedCA,
                broadPermittedCA, rootCertificate()));
    }

    @Test
    void excludedIPSubtreesAreUnionedAsAddressRanges() {
        XmlCertificate firstExcludedCA = certificateWithNameConstraint(GeneralNameType.IP_ADDRESS,
                "#C0000200FFFFFF00", false); // 192.0.2.0/24
        XmlCertificate secondExcludedCA = certificateWithNameConstraint(GeneralNameType.IP_ADDRESS,
                "#C0000300FFFFFF00", false); // 192.0.3.0/24

        XmlCertificate excludedAddress = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.IP_ADDRESS, "#C0000305")); // 192.0.3.5
        assertEquals(XmlStatus.NOT_OK, executeCheck(excludedAddress, secondExcludedCA,
                firstExcludedCA, rootCertificate()));

        XmlCertificate addressOutsideBoth = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.IP_ADDRESS, "#C0000405")); // 192.0.4.5
        assertEquals(XmlStatus.OK, executeCheck(addressOutsideBoth, secondExcludedCA,
                firstExcludedCA, rootCertificate()));
    }

    @Test
    void permittedSubtreesDirectoryNameMatchesCanonicalRDNWhenConstraintTextIsLonger() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "2.5.4.10=TrustedOrg,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=x,O=TrustedOrg,C=US");

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void unsupportedConstrainedGeneralNameTypesAreRejected() {
        for (GeneralNameType type : Arrays.asList(GeneralNameType.OTHER_NAME,
                GeneralNameType.X400_ADDRESS, GeneralNameType.EDI_PARTY_NAME, GeneralNameType.REGISTERED_ID)) {
            XmlCertificate caCertificate = certificateWithNameConstraint(type, "constraint", false);
            XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                    subjectAlternativeName(type, "name"));

            assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()),
                    "An excluded " + type + " must not be accepted without a supported matcher");
            XmlCertificate permittedCA = certificateWithNameConstraint(type, "constraint", true);
            assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, permittedCA, rootCertificate()),
                    "A permitted " + type + " must not be accepted without a supported matcher");
        }
    }

    @Test
    void excludedSubtreesRFC822NameRejectsSubdomainMailboxWithTrailingDotDomain() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, ".bank.com", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "user@sub.bank.com."));

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void legacyMailboxSpecificRFC822ConstraintRemainsSupported() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.RFC822_NAME,
                "ceo@bank.com", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "ceo@BANK.COM"));

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void legacyMailboxConstraintMatchesLocalPartCaseSensitively() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.RFC822_NAME,
                "CEO@bank.com", false);
        XmlCertificate signCertificate = certificateWithSubject("CN=EE,O=Test,C=US",
                subjectAlternativeName(GeneralNameType.RFC822_NAME, "ceo@bank.com"));

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedDirectoryNameConstraintDoesNotApplyToEmptySubjectDN() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "O=TrustedOrg,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject("",
                subjectAlternativeName(GeneralNameType.DNS_NAME, "www.example.com"));

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void excludedDirectoryNameConstraintDoesNotApplyToEmptySubjectDN() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "O=TrustedOrg,C=US", false);
        XmlCertificate signCertificate = certificateWithSubject("");

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedSubtreesDirectoryNameNormalizesInsignificantSpaces() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "O=Trusted Org,C=US", true);
        XmlCertificate signCertificate = certificateWithSubject("CN=x,O=  Trusted   Org  ,C=US");

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedDirectoryNameWithOpaqueUnconstrainedLeafRDNIsValid() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=rep,O=Mini,CN=SR", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "C=SK,L=Bratislava,2.5.4.5=#534b2d353033343932130e4e54523837,OU=rep,O=Mini,CN=SR");

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedDirectoryNameIgnoresUnconstrainedOddLengthHexLeafAttribute() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                "OU=rep,O=Mini,CN=SR", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "C=SK,2.5.4.5=#0c0,OU=rep,O=Mini,CN=SR");

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void permittedDirectoryNameWithOpaqueConstrainedRDNIsValid() {
        String opaqueSerialNumber = "2.5.4.5=#534b2d353033343932130e4e54523837";
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.DIRECTORY_NAME,
                opaqueSerialNumber + ",OU=rep,O=Mini,CN=SR", true);
        XmlCertificate signCertificate = certificateWithSubject(
                "C=SK,L=Bratislava," + opaqueSerialNumber + ",OU=rep,O=Mini,CN=SR");

        assertEquals(XmlStatus.OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void malformedSubjectEmailAddressFailsClosedWithoutThrowing() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "bank.com", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "1.2.840.113549.1.9.1=#0c0,CN=EE,O=Test,C=US");

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    @Test
    void subjectEmailAddressIsExtractedDespiteUnrelatedMalformedHexAttribute() {
        XmlCertificate caCertificate = certificateWithNameConstraint(GeneralNameType.RFC822_NAME, "bank.com", false);
        XmlCertificate signCertificate = certificateWithSubject(
                "2.5.4.5=#0c0,1.2.840.113549.1.9.1=#160c63656f4062616e6b2e636f6d,CN=EE,O=Test,C=US");

        assertEquals(XmlStatus.NOT_OK, executeCheck(signCertificate, caCertificate, rootCertificate()));
    }

    private XmlCertificate rootCertificate() {
        XmlCertificate rootCertificate = new XmlCertificate();
        rootCertificate.setSelfSigned(true);
        return rootCertificate;
    }

    private XmlCertificate certificateWithoutNameConstraints() {
        return new XmlCertificate();
    }

    private XmlCertificate certificateWithEmptyNameConstraints() {
        return certificateWithNameConstraints(constraints -> { });
    }

    private XmlCertificate certificateWithNameConstraint(GeneralNameType type, String value, boolean permitted) {
        return certificateWithNameConstraints(constraints -> {
            if (permitted) {
                addPermitted(constraints, type, value);
            } else {
                addExcluded(constraints, type, value);
            }
        });
    }

    private XmlCertificate certificateWithNameConstraints(Consumer<XmlNameConstraints> configure) {
        XmlCertificate certificate = new XmlCertificate();
        XmlNameConstraints nameConstraints = new XmlNameConstraints();
        nameConstraints.setOID(CertificateExtensionEnum.NAME_CONSTRAINTS.getOid());
        configure.accept(nameConstraints);
        certificate.getCertificateExtensions().add(nameConstraints);
        return certificate;
    }

    private void addPermitted(XmlNameConstraints constraints, GeneralNameType type, String value) {
        constraints.getPermittedSubtrees().add(generalName(type, value));
    }

    private void addExcluded(XmlNameConstraints constraints, GeneralNameType type, String value) {
        constraints.getExcludedSubtrees().add(generalName(type, value));
    }

    private XmlGeneralSubtree generalName(GeneralNameType type, String value) {
        XmlGeneralSubtree generalName = new XmlGeneralSubtree();
        generalName.setType(type);
        generalName.setValue(value);
        return generalName;
    }

    private XmlGeneralName subjectAlternativeName(GeneralNameType type, String value) {
        XmlGeneralName generalName = new XmlGeneralName();
        generalName.setType(type);
        generalName.setValue(value);
        return generalName;
    }

    private XmlCertificate certificateWithSubject(String subjectDN, XmlGeneralName... subjectAlternativeNames) {
        XmlCertificate certificate = new XmlCertificate();
        XmlDistinguishedName distinguishedName = new XmlDistinguishedName();
        distinguishedName.setFormat("RFC2253");
        distinguishedName.setValue(subjectDN);
        certificate.getSubjectDistinguishedName().add(distinguishedName);
        if (subjectAlternativeNames.length > 0) {
            XmlSubjectAlternativeNames san = new XmlSubjectAlternativeNames();
            san.setOID(CertificateExtensionEnum.SUBJECT_ALTERNATIVE_NAME.getOid());
            san.getSubjectAlternativeName().addAll(Arrays.asList(subjectAlternativeNames));
            certificate.getCertificateExtensions().add(san);
        }
        return certificate;
    }

    private XmlStatus executeCheck(XmlCertificate signCertificate, XmlCertificate... certificateChain) {
        List<XmlChainItem> chainItems = new ArrayList<>();
        for (XmlCertificate chainCertificate : certificateChain) {
            XmlChainItem chainItem = new XmlChainItem();
            chainItem.setCertificate(chainCertificate);
            chainItems.add(chainItem);
        }
        signCertificate.setCertificateChain(chainItems);

        LevelConstraint constraint = new LevelConstraint();
        constraint.setLevel(Level.FAIL);
        XmlSubXCV result = new XmlSubXCV();
        CertificateNameConstraintsCheck check = new CertificateNameConstraintsCheck(i18nProvider, result,
                new CertificateWrapper(signCertificate), new LevelConstraintWrapper(constraint));
        check.execute();
        List<XmlConstraint> constraints = result.getConstraint();
        assertEquals(1, constraints.size());
        return constraints.get(0).getStatus();
    }

}
