package eu.europa.esig.dss.validation.process.bbb.fc;

import eu.europa.esig.dss.detailedreport.jaxb.XmlConstraint;
import eu.europa.esig.dss.detailedreport.jaxb.XmlFC;
import eu.europa.esig.dss.detailedreport.jaxb.XmlStatus;
import eu.europa.esig.dss.diagnostic.jaxb.XmlContainerInfo;
import eu.europa.esig.dss.enumerations.Level;
import eu.europa.esig.dss.policy.LevelConstraintWrapper;
import eu.europa.esig.dss.policy.jaxb.LevelConstraint;
import eu.europa.esig.dss.validation.process.bbb.AbstractTestCheck;
import eu.europa.esig.dss.validation.process.bbb.fc.checks.FilenameNoDuplicateCheck;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class FilenameNoDuplicateCheckTest extends AbstractTestCheck {

    @Test
    void validTest() {
        XmlContainerInfo xmlContainerInfo = new XmlContainerInfo();
        xmlContainerInfo.getContentFiles().add("hello.txt");
        xmlContainerInfo.getContentFiles().add("bye.txt");

        LevelConstraint constraint = new LevelConstraint();
        constraint.setLevel(Level.FAIL);

        XmlFC result = new XmlFC();
        FilenameNoDuplicateCheck fndc = new FilenameNoDuplicateCheck(i18nProvider, result, xmlContainerInfo,
                new LevelConstraintWrapper(constraint));
        fndc.execute();

        List<XmlConstraint> constraints = result.getConstraint();
        assertEquals(1, constraints.size());
        assertEquals(XmlStatus.OK, constraints.get(0).getStatus());
    }

    @Test
    void invalidTest() {
        XmlContainerInfo xmlContainerInfo = new XmlContainerInfo();
        xmlContainerInfo.getContentFiles().add("hello.txt");
        xmlContainerInfo.getContentFiles().add("hello.txt");
        xmlContainerInfo.getContentFiles().add("bye.txt");

        LevelConstraint constraint = new LevelConstraint();
        constraint.setLevel(Level.FAIL);

        XmlFC result = new XmlFC();
        FilenameNoDuplicateCheck fndc = new FilenameNoDuplicateCheck(i18nProvider, result, xmlContainerInfo,
                new LevelConstraintWrapper(constraint));
        fndc.execute();

        List<XmlConstraint> constraints = result.getConstraint();
        assertEquals(1, constraints.size());
        assertEquals(XmlStatus.NOT_OK, constraints.get(0).getStatus());
    }

    @Test
    void noFilesTest() {
        XmlContainerInfo xmlContainerInfo = new XmlContainerInfo();
        LevelConstraint constraint = new LevelConstraint();
        constraint.setLevel(Level.FAIL);

        XmlFC result = new XmlFC();
        FilenameNoDuplicateCheck fndc = new FilenameNoDuplicateCheck(i18nProvider, result, xmlContainerInfo,
                new LevelConstraintWrapper(constraint));
        fndc.execute();

        List<XmlConstraint> constraints = result.getConstraint();
        assertEquals(1, constraints.size());
        assertEquals(XmlStatus.OK, constraints.get(0).getStatus());
    }

}