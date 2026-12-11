package eu.europa.esig.dss.jades.extension.extender;

import eu.europa.esig.dss.enumerations.SignatureProfile;
import eu.europa.esig.dss.jades.JAdESSignatureParameters;
import eu.europa.esig.dss.model.DSSDocument;

class JAdESExtenderBToLTAWithClearEtsiUParamsTest extends JAdESExtenderBToLTATest {

    private SignatureProfile signatureProfile;

    @Override
    protected DSSDocument extendSignature(DSSDocument signedDocument) throws Exception {
        signatureProfile = SignatureProfile.BASELINE_LTA;
        return super.extendSignature(signedDocument);
    }

    @Override
    protected JAdESSignatureParameters getExtensionParameters() {
        JAdESSignatureParameters extensionParameters = super.getExtensionParameters();
        extensionParameters.setBase64UrlEncodedEtsiUComponents(false);
        return extensionParameters;
    }

    @Override
    protected SignatureProfile getTargetSignatureProfile() {
        return signatureProfile;
    }

}
