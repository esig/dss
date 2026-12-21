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
package eu.europa.esig.dss.validation.process.bbb.xcv.sub.checks;

import eu.europa.esig.dss.detailedreport.jaxb.XmlSubXCV;
import eu.europa.esig.dss.diagnostic.CertificateWrapper;
import eu.europa.esig.dss.diagnostic.jaxb.XmlGeneralName;
import eu.europa.esig.dss.diagnostic.jaxb.XmlGeneralSubtree;
import eu.europa.esig.dss.enumerations.GeneralNameType;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.i18n.I18nProvider;
import eu.europa.esig.dss.i18n.MessageTag;
import eu.europa.esig.dss.model.policy.LevelRule;
import eu.europa.esig.dss.utils.Utils;
import eu.europa.esig.dss.validation.process.ChainItem;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * This check verifies the validity of the certificate in regard to "Name constraint"
 * certificate extension's value in its certificate chain.
 * Supports directoryName, rfc822Name, dNSName, uniformResourceIdentifier and iPAddress constraints.
 *
 */
public class CertificateNameConstraintsCheck extends ChainItem<XmlSubXCV> {

    private static final Logger LOG = LoggerFactory.getLogger(CertificateNameConstraintsCheck.class);


    /** Certificate to check */
    private final CertificateWrapper certificate;

    /**
     * Default constructor
     *
     * @param i18nProvider {@link I18nProvider}
     * @param result the result
     * @param certificate {@link CertificateWrapper}
     * @param constraint {@link LevelRule}
     */
    public CertificateNameConstraintsCheck(I18nProvider i18nProvider, XmlSubXCV result, CertificateWrapper certificate,
                                           LevelRule constraint) {
        super(i18nProvider, result, constraint);
        this.certificate = certificate;
    }

    @Override
    protected boolean process() {
        /*
         * 6.1.2. Initialization
         */
        final List<CertificateWrapper> certificateChain = new ArrayList<>();
        certificateChain.add(certificate);
        certificateChain.addAll(certificate.getCertificateChain()); // current certificate is not returned
        /*
         * (b) permitted_subtrees:  a set of root names for each name type
         * (e.g., X.500 distinguished names, email addresses, or IP
         * addresses) defining a set of subtrees within which all
         * subject names in subsequent certificates in the certification
         * path MUST fall. This variable includes a set for each name
         * type, and the initial value is initial-permitted-subtrees.
         */
        Map<GeneralNameType, Set<XmlGeneralName>> permittedSubtrees = null;
        /*
         * (c) excluded_subtrees:  a set of root names for each name type
         * (e.g., X.500 distinguished names, email addresses, or IP
         * addresses) defining a set of subtrees within which no subject
         * name in subsequent certificates in the certification path may
         * fall. This variable includes a set for each name type, and
         * the initial value is initial-excluded-subtrees.
         */
        Map<GeneralNameType, Set<XmlGeneralName>> excludedSubtrees = null;

        /*
         * 6.1.3. Basic Certificate Processing
         * The basic path processing actions to be performed for certificate i
         * (for all i in [1..n]) are listed below.
         */
        for (int i = certificateChain.size() - 1; i > -1; i--) {
            final CertificateWrapper cert = certificateChain.get(i);
            /*
             * (b) If certificate i is self-issued and it is not the final
             * certificate in the path, skip this step for certificate i.
             * Otherwise, verify that the subject name is within one of the
             * permitted_subtrees for X.500 distinguished names, and verify
             * that each of the alternative names in the subjectAltName
             * extension (critical or non-critical) is within one of the
             * permitted_subtrees for that name type.
             */
            // perform validation only for the current certificate to support flexible validation policy
            if (i == 0) {
                final String certDN = cert.getCertificateDN();
                final List<XmlGeneralName> subAltNames = new ArrayList<>();
                if (Utils.isCollectionNotEmpty(cert.getSubjectAlternativeNames())) {
                    subAltNames.addAll(cert.getSubjectAlternativeNames());
                }
                final boolean emailConstraintsPresent = containsNameType(permittedSubtrees, GeneralNameType.RFC822_NAME)
                        || containsNameType(excludedSubtrees, GeneralNameType.RFC822_NAME);
                final boolean directoryNameConstraintsPresent = containsNameType(permittedSubtrees, GeneralNameType.DIRECTORY_NAME)
                        || containsNameType(excludedSubtrees, GeneralNameType.DIRECTORY_NAME);
                if (!Utils.isStringEmpty(certDN) && directoryNameConstraintsPresent
                        && !isValidDistinguishedName(certDN)) {
                    // A malformed subject Name must not be treated as outside a directoryName subtree.
                    return false;
                }
                /*
                 * RFC 5280, Section 4.2.1.10: apply rfc822Name constraints to the
                 * subject emailAddress attribute only when subjectAltName is absent.
                 * A valid subjectAltName contains at least one GeneralName.
                 */
                if (subAltNames.isEmpty() && emailConstraintsPresent) {
                    // Do not parse the complete DN unless an rfc822Name constraint needs the fallback.
                    // Other attributes can contain opaque legacy values that are irrelevant here.
                    subAltNames.addAll(getEmailAddressDNIfPresent(certDN));
                }
                if (!validateConstrainedNames(certDN, subAltNames, permittedSubtrees, excludedSubtrees)) {
                    return false;
                }

                if (permittedSubtrees != null) {
                    Set<XmlGeneralName> dnGeneralNames = permittedSubtrees.get(GeneralNameType.DIRECTORY_NAME);
                    if (dnGeneralNames != null && !isWithinDNSubtrees(certDN, dnGeneralNames)) {
                        return false;
                    }
                    for (XmlGeneralName subAltName : subAltNames) {
                        Set<XmlGeneralName> subtreesOfType = permittedSubtrees.get(subAltName.getType());
                        if (subtreesOfType != null && !isWithinSubtrees(subAltName, subtreesOfType)) {
                            return false;
                        }
                    }
                }
                /*
                 * (c) If certificate i is self-issued and it is not the final
                 * certificate in the path, skip this step for certificate i.
                 * Otherwise, verify that the subject name is not within any of
                 * the excluded_subtrees for X.500 distinguished names, and
                 * verify that each of the alternative names in the
                 * subjectAltName extension (critical or non-critical) is not
                 * within any of the excluded_subtrees for that name type.
                 */
                if (excludedSubtrees != null) {
                    Set<XmlGeneralName> dnGeneralNames = excludedSubtrees.get(GeneralNameType.DIRECTORY_NAME);
                    if (dnGeneralNames != null && !Utils.isStringEmpty(certDN)
                            && isWithinDNSubtrees(certDN, dnGeneralNames)) {
                        return false;
                    }
                    for (XmlGeneralName subAltName : subAltNames) {
                        Set<XmlGeneralName> subtreesOfType = excludedSubtrees.get(subAltName.getType());
                        if (subtreesOfType != null && isWithinSubtrees(subAltName, subtreesOfType)) {
                            return false;
                        }
                    }
                }
            }
            /*
             * 6.1.4. Preparation for Certificate i+1
             *
             * (g) If a name constraints extension is included in the
             * certificate, modify the permitted_subtrees and
             * excluded_subtrees state variables as follows:
             */
            final Map<GeneralNameType, Set<XmlGeneralName>> certPermittedSubtrees = toXmlGeneralNameMap(cert.getPermittedSubtrees());
            final Map<GeneralNameType, Set<XmlGeneralName>> certExcludedSubtrees = toXmlGeneralNameMap(cert.getExcludedSubtrees());
            /*
             * (1) If permittedSubtrees is present in the certificate, set
             * the permitted_subtrees state variable to the intersection
             * of its previous value and the value indicated in the
             * extension field. If permittedSubtrees does not include a
             * particular name type, the permitted_subtrees state
             * variable is unchanged for that name type. For example,
             * the intersection of example.com and foo.example.com is
             * foo.example.com. And the intersection of example.com and
             * example.net is the empty set.
             */
            if (certPermittedSubtrees != null) {
                if (permittedSubtrees != null) {
                    permittedSubtrees = intersectNew(permittedSubtrees, certPermittedSubtrees);
                } else {
                    permittedSubtrees = certPermittedSubtrees;
                }
            }

            /* (2) If excludedSubtrees is present in the certificate, set the
             * excluded_subtrees state variable to the union of its
             * previous value and the value indicated in the extension
             * field. If excludedSubtrees does not include a particular
             * name type, the excluded_subtrees state variable is
             * unchanged for that name type. For example, the union of
             * the name spaces example.com and foo.example.com is
             * example.com.  And the union of example.com and example.net
             * is both name spaces.
             */
            if (certExcludedSubtrees != null) {
                if (excludedSubtrees != null) {
                    excludedSubtrees = unionNew(excludedSubtrees, certExcludedSubtrees);
                } else {
                    excludedSubtrees = certExcludedSubtrees;
                }
            }
        }

        return true;
    }

    private boolean validateConstrainedNames(String subjectDN, List<XmlGeneralName> names,
                                             Map<GeneralNameType, Set<XmlGeneralName>> permittedSubtrees,
                                             Map<GeneralNameType, Set<XmlGeneralName>> excludedSubtrees) {
        final boolean uriConstraintsPresent = containsNameType(permittedSubtrees, GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER)
                || containsNameType(excludedSubtrees, GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER);
        final boolean emailConstraintsPresent = containsNameType(permittedSubtrees, GeneralNameType.RFC822_NAME)
                || containsNameType(excludedSubtrees, GeneralNameType.RFC822_NAME);
        if (!Utils.isStringEmpty(subjectDN)
                && hasUnsupportedDistanceConstraints(GeneralNameType.DIRECTORY_NAME, permittedSubtrees, excludedSubtrees)) {
            return false;
        }
        for (XmlGeneralName name : names) {
            GeneralNameType type = name.getType();
            if (hasUnsupportedDistanceConstraints(type, permittedSubtrees, excludedSubtrees)) {
                // RFC 5280 permits only minimum=0 and no maximum in this profile.
                return false;
            }
            if (isUnsupportedNameType(type)
                    && (containsNameType(permittedSubtrees, type) || containsNameType(excludedSubtrees, type))) {
                // Name constraints for these complex name forms are not implemented. Fail closed.
                return false;
            }
        }
        if (!uriConstraintsPresent && !emailConstraintsPresent) {
            return true;
        }
        for (XmlGeneralName name : names) {
            if (uriConstraintsPresent && GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER.equals(name.getType())
                    && getURIHost(name.getValue()) == null) {
                // RFC 5280, Section 4.2.1.10: a constrained URI must have an FQDN host.
                return false;
            }
            if (emailConstraintsPresent && GeneralNameType.RFC822_NAME.equals(name.getType())
                    && !isValidRFC822Name(name.getValue())) {
                // Do not treat malformed mailboxes as safely outside an excluded subtree.
                return false;
            }
        }
        return true;
    }

    private boolean hasUnsupportedDistanceConstraints(GeneralNameType type,
                                                      Map<GeneralNameType, Set<XmlGeneralName>> permittedSubtrees,
                                                      Map<GeneralNameType, Set<XmlGeneralName>> excludedSubtrees) {
        return hasUnsupportedDistanceConstraints(type, permittedSubtrees)
                || hasUnsupportedDistanceConstraints(type, excludedSubtrees);
    }

    private boolean hasUnsupportedDistanceConstraints(GeneralNameType type,
                                                      Map<GeneralNameType, Set<XmlGeneralName>> constraints) {
        if (constraints == null || !constraints.containsKey(type)) {
            return false;
        }
        for (XmlGeneralName generalName : constraints.get(type)) {
            if (generalName instanceof XmlGeneralSubtree) {
                XmlGeneralSubtree subtree = (XmlGeneralSubtree) generalName;
                BigInteger minimum = subtree.getMinimum();
                if ((minimum != null && minimum.signum() != 0) || subtree.getMaximum() != null) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean containsNameType(Map<GeneralNameType, Set<XmlGeneralName>> constraints, GeneralNameType type) {
        return constraints != null && constraints.containsKey(type);
    }

    private boolean isUnsupportedNameType(GeneralNameType type) {
        return GeneralNameType.OTHER_NAME.equals(type)
                || GeneralNameType.X400_ADDRESS.equals(type)
                || GeneralNameType.EDI_PARTY_NAME.equals(type)
                || GeneralNameType.REGISTERED_ID.equals(type);
    }

    private boolean isValidRFC822Name(String email) {
        if (Utils.isStringEmpty(email)) {
            return false;
        }
        int atIndex = email.lastIndexOf('@');
        if (atIndex <= 0 || atIndex == email.length() - 1) {
            return false;
        }
        String domain = email.substring(atIndex + 1);
        return !domain.endsWith(".") && !domain.startsWith(".") && !domain.contains("..");
    }

    private boolean isValidDistinguishedName(String distinguishedName) {
        try {
            LdapName ldapName = parseRFC2253DN(distinguishedName);
            // LdapName accepts a trailing comma as an empty RDN; X.501 Name does not.
            for (Rdn rdn : ldapName.getRdns()) {
                if (rdn.size() == 0) {
                    return false;
                }
            }
            return true;
        } catch (NamingException | IllegalArgumentException e) {
            LOG.warn("Invalid subject distinguished name '{}'", distinguishedName, e);
            return false;
        }
    }

    private LdapName parseRFC2253DN(String distinguishedName) throws NamingException {
        // LdapName rejects odd-length #hex values even when they are opaque diagnostic data
        // outside the name-constraint subtree. Escape only those malformed hex introducers so
        // the RDN sequence can still be parsed; valid even-length #hex values remain binary.
        List<String> normalizedRdns = new ArrayList<>();
        for (String rdn : splitUnescaped(distinguishedName, ',')) {
            List<String> normalizedAvas = new ArrayList<>();
            for (String ava : splitUnescaped(rdn, '+')) {
                int equalsIndex = indexOfUnescaped(ava, '=');
                if (equalsIndex < 0) {
                    normalizedAvas.add(ava);
                    continue;
                }
                String encodedValue = ava.substring(equalsIndex + 1).trim();
                if (encodedValue.startsWith("#")) {
                    String hexValue = encodedValue.substring(1);
                    if (hexValue.length() % 2 != 0 || !Utils.isHexEncoded(hexValue)) {
                        // Treat an invalid #hex form as an escaped literal, not as DER bytes.
                        encodedValue = "\\#" + hexValue;
                        normalizedAvas.add(ava.substring(0, equalsIndex + 1) + encodedValue);
                        continue;
                    }
                }
                normalizedAvas.add(ava);
            }
            normalizedRdns.add(String.join("+", normalizedAvas));
        }
        return new LdapName(String.join(",", normalizedRdns));
    }

    private Set<XmlGeneralName> getEmailAddressDNIfPresent(String certDN) {
        Set<XmlGeneralName> result = new HashSet<>();
        if (Utils.isStringEmpty(certDN)) {
            return result;
        }

        // Read only emailAddress AVAs. Parsing the entire DN with LdapName is too strict here:
        // a different attribute may be represented by an opaque or legacy #hex value which is
        // irrelevant to the rfc822Name fallback.
        for (String rdn : splitUnescaped(certDN, ',')) {
            for (String ava : splitUnescaped(rdn, '+')) {
                int equalsIndex = indexOfUnescaped(ava, '=');
                if (equalsIndex < 0) {
                    continue;
                }
                String attributeType = ava.substring(0, equalsIndex).trim();
                if (!"1.2.840.113549.1.9.1".equalsIgnoreCase(attributeType)
                        && !"EMAILADDRESS".equalsIgnoreCase(attributeType)) {
                    continue;
                }

                String encodedValue = ava.substring(equalsIndex + 1).trim();
                Object value = decodeRFC2253AttributeValue(encodedValue);
                String emailAddress = decodeEmailAddress(value);
                XmlGeneralName xmlGeneralName = new XmlGeneralName();
                xmlGeneralName.setType(GeneralNameType.RFC822_NAME);
                // Keep an invalid marker when emailAddress is present but cannot be decoded.
                // validateConstrainedNames then fails closed instead of silently ignoring it.
                xmlGeneralName.setValue(emailAddress);
                result.add(xmlGeneralName);
            }
        }
        return result;
    }

    private List<String> splitUnescaped(String value, char delimiter) {
        List<String> result = new ArrayList<>();
        int start = 0;
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) == '\\') {
                // A backslash escapes the following character (including a delimiter).
                i++;
            } else if (value.charAt(i) == delimiter) {
                result.add(value.substring(start, i));
                start = i + 1;
            }
        }
        result.add(value.substring(start));
        return result;
    }

    private int indexOfUnescaped(String value, char searched) {
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) == '\\') {
                i++;
            } else if (value.charAt(i) == searched) {
                return i;
            }
        }
        return -1;
    }

    private Object decodeRFC2253AttributeValue(String encodedValue) {
        if (encodedValue.startsWith("#")) {
            String hexValue = encodedValue.substring(1);
            if (hexValue.length() % 2 != 0 || !Utils.isHexEncoded(hexValue)) {
                return null;
            }
            return Utils.fromHex(hexValue);
        }
        try {
            return Rdn.unescapeValue(encodedValue);
        } catch (IllegalArgumentException e) {
            LOG.debug("Unable to decode RFC 2253 attribute value '{}'", encodedValue, e);
            return null;
        }
    }

    private String decodeEmailAddress(Object value) {
        if (value instanceof String) {
            return (String) value;
        }
        if (!(value instanceof byte[])) {
            return null;
        }
        byte[] derValue = (byte[]) value;
        if (derValue.length < 2 || derValue[0] != 0x16) { // IA5String
            return null;
        }
        int offset = 2;
        int length = derValue[1] & 0xff;
        if ((length & 0x80) != 0) {
            int lengthOctets = length & 0x7f;
            if (lengthOctets == 0 || lengthOctets > 4 || derValue.length < offset + lengthOctets) {
                return null;
            }
            length = 0;
            for (int i = 0; i < lengthOctets; i++) {
                length = (length << 8) | (derValue[offset++] & 0xff);
            }
        }
        if (length != derValue.length - offset) {
            return null;
        }
        for (int i = offset; i < derValue.length; i++) {
            if (derValue[i] < 0) { // IA5String is limited to ASCII
                return null;
            }
        }
        return new String(derValue, offset, length, StandardCharsets.US_ASCII);
    }

    private boolean isWithinSubtrees(XmlGeneralName generalName, Set<XmlGeneralName> permittedSubtrees) {
        for (XmlGeneralName permittedSubtree : permittedSubtrees) {
            if (isWithinSubtree(generalName, permittedSubtree)) {
                return true;
            }
        }
        return false;
    }

    private boolean isWithinDNSubtrees(String certDN, Set<XmlGeneralName> permittedSubtrees) {
        // RFC 5280 applies directoryName constraints to the subject only when it is non-empty.
        if (Utils.isStringEmpty(certDN)) {
            return true;
        }
        for (XmlGeneralName permittedSubtree : permittedSubtrees) {
            if (isWithinDNSubtree(certDN, permittedSubtree.getValue())) {
                return true;
            }
        }
        return false;
    }

    private Map<GeneralNameType, Set<XmlGeneralName>> toXmlGeneralNameMap(Collection<XmlGeneralSubtree> generalSubtrees) {
        if (Utils.isCollectionEmpty(generalSubtrees)) {
            return null;
        }
        Map<GeneralNameType, Set<XmlGeneralName>> result = new EnumMap<>(GeneralNameType.class);
        for (XmlGeneralSubtree generalSubtree : generalSubtrees) {
            Set<XmlGeneralName> values = result.computeIfAbsent(generalSubtree.getType(), k -> new HashSet<>());
            values.add(generalSubtree);
        }
        return result;
    }

    private Map<GeneralNameType, Set<XmlGeneralName>> intersectNew(Map<GeneralNameType, Set<XmlGeneralName>> originalConstraints,
                                                                   Map<GeneralNameType, Set<XmlGeneralName>> currentConstraints) {
        Map<GeneralNameType, Set<XmlGeneralName>> result = new EnumMap<>(GeneralNameType.class);
        for (Map.Entry<GeneralNameType, Set<XmlGeneralName>> currentEntry : currentConstraints.entrySet()) {
            final GeneralNameType type = currentEntry.getKey();
            final Set<XmlGeneralName> currentGeneralNames = currentEntry.getValue();
            final Set<XmlGeneralName> intersection = result.computeIfAbsent(type, k -> new HashSet<>());

            Set<XmlGeneralName> originalSubtrees = originalConstraints.get(type);
            if (originalConstraints.containsKey(type)) {
                if (Utils.isCollectionNotEmpty(originalSubtrees)) {
                    for (XmlGeneralName currentGeneralName : currentGeneralNames) {
                        for (XmlGeneralName originalGeneralName : originalSubtrees) {
                            if (isWithinConstraintSubtree(originalGeneralName, currentGeneralName)) {
                                intersection.add(originalGeneralName);
                            } else if (isWithinConstraintSubtree(currentGeneralName, originalGeneralName)) {
                                intersection.add(currentGeneralName);
                            }
                        }
                    }
                }
                // A present-but-empty set is the empty intersection and must stay empty.
            } else {
                intersection.addAll(currentGeneralNames);
            }
        }

        for (Map.Entry<GeneralNameType, Set<XmlGeneralName>> originalEntry : originalConstraints.entrySet()) {
            if (!result.containsKey(originalEntry.getKey())) {
                final Set<XmlGeneralName> intersection = result.computeIfAbsent(originalEntry.getKey(), k -> new HashSet<>());
                intersection.addAll(originalEntry.getValue());
            }
        }

        return result;
    }

    private Map<GeneralNameType, Set<XmlGeneralName>> unionNew(Map<GeneralNameType, Set<XmlGeneralName>> originalConstraints, Map<GeneralNameType, Set<XmlGeneralName>> currentConstraints) {
        Map<GeneralNameType, Set<XmlGeneralName>> result = new EnumMap<>(GeneralNameType.class);
        for (Map.Entry<GeneralNameType, Set<XmlGeneralName>> currentEntry : currentConstraints.entrySet()) {
            final GeneralNameType type = currentEntry.getKey();
            final Set<XmlGeneralName> currentGeneralNames = currentEntry.getValue();
            final Set<XmlGeneralName> union = result.computeIfAbsent(type, k -> new HashSet<>());

            Set<XmlGeneralName> originalSubtrees = originalConstraints.get(type);
            if (Utils.isCollectionNotEmpty(originalSubtrees)) {
                for (XmlGeneralName currentGeneralName : currentGeneralNames) {
                    for (XmlGeneralName originalGeneralName : originalSubtrees) {
                        if (isWithinConstraintSubtree(originalGeneralName, currentGeneralName)) {
                            union.add(currentGeneralName);
                        } else if (isWithinConstraintSubtree(currentGeneralName, originalGeneralName)) {
                            union.add(originalGeneralName);
                        } else {
                            union.add(currentGeneralName);
                            union.add(originalGeneralName);
                        }
                    }
                }
            } else {
                union.addAll(currentGeneralNames);
            }
        }

        for (Map.Entry<GeneralNameType, Set<XmlGeneralName>> originalEntry : originalConstraints.entrySet()) {
            if (!result.containsKey(originalEntry.getKey())) {
                final Set<XmlGeneralName> union = result.computeIfAbsent(originalEntry.getKey(), k -> new HashSet<>());
                union.addAll(originalEntry.getValue());
            }
        }

        return result;
    }

    private boolean isWithinConstraintSubtree(XmlGeneralName generalName, XmlGeneralName subtreeGeneralName) {
        if (GeneralNameType.UNIFORM_RESOURCE_IDENTIFIER.equals(generalName.getType())) {
            return isWithinURIConstraintSubtree(generalName.getValue(), subtreeGeneralName.getValue());
        }
        if (GeneralNameType.IP_ADDRESS.equals(generalName.getType())) {
            return isWithinIPConstraintSubtree(generalName.getValue(), subtreeGeneralName.getValue());
        }
        return isWithinSubtree(generalName, subtreeGeneralName);
    }

    private boolean isWithinSubtree(XmlGeneralName generalName, XmlGeneralName subtreeGeneralName) {
        if (Utils.isStringEmpty(generalName.getValue()) || Utils.isStringEmpty(subtreeGeneralName.getValue())) {
            return false;
        }
        switch (generalName.getType()) {
            case UNIFORM_RESOURCE_IDENTIFIER:
                return isWithinURISubtree(generalName.getValue(), subtreeGeneralName.getValue());
            case RFC822_NAME:
                return isWithinEmailSubtree(generalName.getValue(), subtreeGeneralName.getValue());
            case DNS_NAME:
                return isWithinDNSSubtree(generalName.getValue(), subtreeGeneralName.getValue());
            case DIRECTORY_NAME:
                return isWithinDNSubtree(generalName.getValue(), subtreeGeneralName.getValue());
            case IP_ADDRESS:
                return isWithinIPAddressSubtree(generalName.getValue(), subtreeGeneralName.getValue());
            case OTHER_NAME:
            case X400_ADDRESS:
            case EDI_PARTY_NAME:
            case REGISTERED_ID:
                LOG.warn("The NameConstraint of type '{}' is not supported. Full comparison is executed.", generalName.getType());
                return isWithinOtherNameSubtree(generalName.getValue(), subtreeGeneralName.getValue());
        }
        return false;
    }

    private boolean isWithinURISubtree(String value, String subtree) {
        return isWithinDomain(getURIHost(value), subtree);
    }

    private boolean isWithinURIConstraintSubtree(String value, String subtree) {
        return isWithinDomain(value, subtree);
    }

    private String getURIHost(String uriValue) {
        if (Utils.isStringEmpty(uriValue)) {
            return null;
        }
        try {
            URI uri = new URI(uriValue);
            String host = uri.getHost(); // excludes userinfo and port; does not rewrite www.
            if (host == null || isIPAddressHost(host)) {
                return null;
            }
            host = removeTrailingDot(host);
            if (!host.contains(".") || host.startsWith(".") || host.endsWith(".") || host.contains("..")) {
                return null;
            }
            return host;
        } catch (URISyntaxException e) {
            return null;
        }
    }

    private boolean isIPAddressHost(String host) {
        if (host.startsWith("[") || host.indexOf(':') >= 0) {
            return true; // IPv6 literal
        }
        String[] labels = host.split("\\.");
        if (labels.length != 4) {
            return false;
        }
        for (String label : labels) {
            if (label.isEmpty() || !label.chars().allMatch(Character::isDigit)) {
                return false;
            }
            try {
                if (Integer.parseInt(label) > 255) {
                    return false;
                }
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }

    private String removeTrailingDot(String domain) {
        return domain != null && domain.endsWith(".") ? domain.substring(0, domain.length() - 1) : domain;
    }

    private boolean isWithinDomain(String value, String domain) {
        if (Utils.isStringEmpty(value) || Utils.isStringEmpty(domain)) {
            return false;
        }
        value = removeTrailingDot(value);
        domain = removeTrailingDot(domain);
        if (domain.startsWith(".")) {
            return value.toLowerCase(java.util.Locale.ROOT).endsWith(domain.toLowerCase(java.util.Locale.ROOT));
        }
        return domain.equalsIgnoreCase(value);
    }

    private boolean isWithinEmailSubtree(String value, String subtree) {
        if (isEmail(subtree)) {
            // Retain RFC 5280 mailbox-constraint matching for legacy certificates; RFC 9549
            // removes mailbox-specific constraints for newly issued certificates.
            // Match the local-part exactly and the domain case-insensitively.
            int valueAt = value.lastIndexOf('@');
            int subtreeAt = subtree.lastIndexOf('@');
            return valueAt > 0 && subtreeAt > 0
                    && value.substring(0, valueAt).equals(subtree.substring(0, subtreeAt))
                    && value.substring(valueAt + 1).equalsIgnoreCase(subtree.substring(subtreeAt + 1));
        }
        if (isEmail(value)) {
            value = getDomainNameFromEmail(value);
        }
        return isWithinDomain(value, subtree);
    }

    private boolean isEmail(String str) {
        return str != null && str.indexOf('@') != -1;
    }

    private String getDomainNameFromEmail(String email) {
        return email.substring(email.lastIndexOf('@') + 1);
    }

    private boolean isWithinDNSSubtree(String value, String subtree) {
        value = removeTrailingDot(value);
        subtree = removeTrailingDot(subtree);
        if (Utils.isStringEmpty(value) || Utils.isStringEmpty(subtree) || value.contains("..") || subtree.contains("..")) {
            return false;
        }
        String[] valueArray = value.split("\\.", -1);
        String[] subTreeArray = subtree.split("\\.", -1);
        int diff = valueArray.length - subTreeArray.length;
        if (diff < 0) {
            return false;
        }
        for (int i = 0; i < subTreeArray.length; i++) {
            if (!subTreeArray[subTreeArray.length - 1 - i]
                    .equalsIgnoreCase(valueArray[valueArray.length - 1 - i])) {
                return false;
            }
        }
        return true;
    }

    private boolean isWithinDNSubtree(String value, String subtree) {
        try {
            List<Rdn> subjectRdns = parseRFC2253DN(value).getRdns();
            List<Rdn> constraintRdns = parseRFC2253DN(subtree).getRdns();
            if (subjectRdns.size() < constraintRdns.size()) {
                return false;
            }
            // LdapName exposes RDNs from right to left; compare the root-side prefix only.
            // Leaf-side RDNs can contain opaque legacy values and are outside this subtree test.
            for (int i = 0; i < constraintRdns.size(); i++) {
                if (!getCanonicalRDN(subjectRdns.get(i)).equals(getCanonicalRDN(constraintRdns.get(i)))) {
                    return false;
                }
            }
            return true;
        } catch (NamingException | IllegalArgumentException e) {
            LOG.warn("Unable to compare directoryName '{}' with constraint '{}'", value, subtree, e);
            return false;
        }
    }

    private String getCanonicalRDN(Rdn rdn) throws NamingException {
        try {
            // Use the JDK's X.500 canonicalization for ordinary DirectoryString RDNs.
            return new X500Principal(rdn.toString()).getName(X500Principal.CANONICAL);
        } catch (IllegalArgumentException e) {
            // Some diagnostic RFC 2253 names contain opaque #hex values which are not valid
            // DER encodings. Preserve those values byte-for-byte instead of failing the
            // comparison for an otherwise comparable RDN.
            return getCanonicalOpaqueRDN(rdn);
        }
    }

    private String getCanonicalOpaqueRDN(Rdn rdn) throws NamingException {
        List<String> canonicalAttributes = new ArrayList<>();
        Attributes attributes = rdn.toAttributes();
        NamingEnumeration<? extends Attribute> attributeEnumeration = attributes.getAll();
        try {
            while (attributeEnumeration.hasMore()) {
                Attribute attribute = attributeEnumeration.next();
                String canonicalType = getCanonicalAttributeType(attribute.getID());
                NamingEnumeration<?> values = attribute.getAll();
                try {
                    while (values.hasMore()) {
                        Object value = values.next();
                        canonicalAttributes.add(canonicalType + "=" + getCanonicalAttributeValue(attribute.getID(), value));
                    }
                } finally {
                    values.close();
                }
            }
        } finally {
            attributeEnumeration.close();
        }
        if (canonicalAttributes.isEmpty()) {
            throw new IllegalArgumentException("Empty RDN");
        }
        // Attribute order inside a multi-valued RDN is not significant.
        java.util.Collections.sort(canonicalAttributes);
        return String.join("+", canonicalAttributes);
    }

    private String getCanonicalAttributeType(String attributeType) {
        try {
            String canonical = new X500Principal(attributeType + "=placeholder").getName(X500Principal.CANONICAL);
            int equalsIndex = canonical.indexOf('=');
            return equalsIndex >= 0 ? canonical.substring(0, equalsIndex) : attributeType.toLowerCase(java.util.Locale.ROOT);
        } catch (IllegalArgumentException e) {
            return attributeType.toLowerCase(java.util.Locale.ROOT);
        }
    }

    private String getCanonicalAttributeValue(String attributeType, Object value) {
        if (value instanceof byte[]) {
            return "#" + toHex((byte[]) value);
        }
        if (value instanceof String) {
            try {
                String canonical = new X500Principal(attributeType + "=" + Rdn.escapeValue(value))
                        .getName(X500Principal.CANONICAL);
                int equalsIndex = canonical.indexOf('=');
                return equalsIndex >= 0 ? canonical.substring(equalsIndex + 1) : canonical;
            } catch (IllegalArgumentException e) {
                // Unknown syntaxes have no generic string-preparation rule available here.
                return String.valueOf(value);
            }
        }
        return String.valueOf(value);
    }

    private String toHex(byte[] value) {
        StringBuilder result = new StringBuilder(value.length * 2);
        for (byte b : value) {
            result.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xff));
        }
        return result.toString();
    }

    private boolean isWithinIPAddressSubtree(String value, String subtree) {
        byte[] ipAddress = toByteArrayIPAddress(value);
        byte[] constraint = toByteArrayIPAddress(subtree);
        int addressLength = ipAddress.length;
        if ((addressLength != 4 && addressLength != 16) || constraint.length != addressLength * 2) {
            return false;
        }

        byte[] subnetMask = Utils.subarray(constraint, addressLength, constraint.length);
        for (int i = 0; i < addressLength; i++) {
            if ((ipAddress[i] & subnetMask[i]) != (constraint[i] & subnetMask[i])) {
                return false;
            }
        }
        return true;
    }

    /**
     * Checks whether one IP address-and-mask subtree is contained in another.
     * A subtree is a concatenation of the network address and its mask.
     */
    private boolean isWithinIPConstraintSubtree(String value, String subtree) {
        byte[] valueConstraint = toByteArrayIPAddress(value);
        byte[] subtreeConstraint = toByteArrayIPAddress(subtree);
        if ((valueConstraint.length != 8 && valueConstraint.length != 32)
                || subtreeConstraint.length != valueConstraint.length) {
            return false;
        }

        int addressLength = valueConstraint.length / 2;
        for (int i = 0; i < addressLength; i++) {
            byte valueMask = valueConstraint[addressLength + i];
            byte subtreeMask = subtreeConstraint[addressLength + i];
            // Every bit fixed by the parent subtree must also be fixed by the child.
            if ((valueMask & subtreeMask) != subtreeMask) {
                return false;
            }
            // The child's network address must agree on every parent-constrained bit.
            if (((valueConstraint[i] ^ subtreeConstraint[i]) & subtreeMask) != 0) {
                return false;
            }
        }
        return true;
    }

    private byte[] toByteArrayIPAddress(String ipAddress) {
        // consider internal hex-encoded values
        if (ipAddress.startsWith("#")) {
            ipAddress = ipAddress.replace("#", "");
            if (Utils.isHexEncoded(ipAddress)) {
                return Utils.fromHex(ipAddress);
            }
        }
        LOG.debug("Incorrectly encoded IP Address value: {}", ipAddress);
        return ipAddress.getBytes();
    }

    private boolean isWithinOtherNameSubtree(String value, String subtree) {
        return subtree.equals(value);
    }

    @Override
    protected MessageTag getMessageTag() {
        return MessageTag.BBB_XCV_DCSBSINC;
    }

    @Override
    protected MessageTag getErrorMessageTag() {
        return MessageTag.BBB_XCV_DCSBSINC_ANS;
    }

    @Override
    protected Indication getFailedIndicationForConclusion() {
        return Indication.INDETERMINATE;
    }

    @Override
    protected SubIndication getFailedSubIndicationForConclusion() {
        return SubIndication.CERTIFICATE_CHAIN_GENERAL_FAILURE;
    }

}
