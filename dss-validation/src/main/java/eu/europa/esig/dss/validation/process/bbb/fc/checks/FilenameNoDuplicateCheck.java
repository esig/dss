package eu.europa.esig.dss.validation.process.bbb.fc.checks;

import eu.europa.esig.dss.detailedreport.jaxb.XmlFC;
import eu.europa.esig.dss.diagnostic.jaxb.XmlContainerInfo;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.i18n.I18nProvider;
import eu.europa.esig.dss.i18n.MessageTag;
import eu.europa.esig.dss.model.ContainerInfo;
import eu.europa.esig.dss.model.policy.LevelRule;
import eu.europa.esig.dss.validation.process.ChainItem;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Verifies whether the ASiC container contains any duplicate filenames
 *
 */
public class FilenameNoDuplicateCheck extends ChainItem<XmlFC> {

    /** The container info */
    private final XmlContainerInfo containerInfo;

    /**
     * Default constructor
     *
     * @param i18nProvider {@link I18nProvider}
     * @param result {@link XmlFC}
     * @param containerInfo {@link ContainerInfo}
     * @param constraint {@link LevelRule}
     */
    public FilenameNoDuplicateCheck(I18nProvider i18nProvider, XmlFC result, XmlContainerInfo containerInfo,
                                    LevelRule constraint) {
        super(i18nProvider, result, constraint);
        this.containerInfo = containerInfo;
    }

    @Override
    protected boolean process() {
        List<String> signedDocumentFilenames = containerInfo.getContentFiles();
        return new HashSet<>(signedDocumentFilenames).size() == signedDocumentFilenames.size();
    }

    @Override
    protected MessageTag getMessageTag() {
        return MessageTag.BBB_FC_ISDIA;
    }

    @Override
    protected MessageTag getErrorMessageTag() {
        return MessageTag.BBB_FC_ISDIA_ANS;
    }

    @Override
    protected Indication getFailedIndicationForConclusion() {
        return Indication.FAILED;
    }

    @Override
    protected SubIndication getFailedSubIndicationForConclusion() {
        return SubIndication.FORMAT_FAILURE;
    }

    @Override
    protected String buildAdditionalInfo() {
        List<String> signedDocumentFilenames = containerInfo.getContentFiles();
        HashSet<String> uniqueFilenames = new HashSet<>(signedDocumentFilenames);
        if (uniqueFilenames.size() != signedDocumentFilenames.size()) {
            Set<String> duplicateEntries = uniqueFilenames.stream().filter(s -> signedDocumentFilenames.stream()
                    .filter(s::equals).count() > 1).collect(Collectors.toSet());
            return i18nProvider.getMessage(MessageTag.REFERENCES_WITH_NAMES, duplicateEntries);
        }
        return null;
    }

}
