package eu.europa.esig.dss.jades.extension.extender;

import eu.europa.esig.dss.jades.JAdESSignatureParameters;

class JAdESExtenderLTAToLTAWithClearEtsiUParamsTest extends JAdESExtenderLTAToLTATest {

    @Override
    protected JAdESSignatureParameters getSignatureParameters() {
        JAdESSignatureParameters signatureParameters = super.getSignatureParameters();
        signatureParameters.setBase64UrlEncodedEtsiUComponents(false);
        return signatureParameters;
    }

    @Override
    protected JAdESSignatureParameters getExtensionParameters() {
        JAdESSignatureParameters extensionParameters = super.getExtensionParameters();
        extensionParameters.setBase64UrlEncodedEtsiUComponents(false);
        return extensionParameters;
    }

}
