package fr.thomasdelorge.spi.workflow.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.keycloak.common.util.MultivaluedHashMap;

class WorkflowAuditSupportTest {

    @Test
    void parseStepAllowlistEmptyMeansAllowAll() {
        assertTrue(WorkflowAuditSupport.parseStepAllowlist(null).isEmpty());
        assertTrue(WorkflowAuditSupport.parseStepAllowlist("").isEmpty());
        assertTrue(WorkflowAuditSupport.parseStepAllowlist("  ").isEmpty());
    }

    @Test
    void parseStepAllowlistNormalizesIds() {
        Optional<Set<String>> allowlist = WorkflowAuditSupport.parseStepAllowlist(" Grant-Role , delete-user,");
        assertTrue(allowlist.isPresent());
        assertEquals(Set.of("grant-role", "delete-user"), allowlist.get());
    }

    @Test
    void isStepAllowedWithoutAllowlist() {
        assertTrue(WorkflowAuditSupport.isStepAllowed(Optional.empty(), "grant-role"));
        assertFalse(WorkflowAuditSupport.isStepAllowed(Optional.empty(), null));
    }

    @Test
    void isStepAllowedWithAllowlist() {
        Optional<Set<String>> allowlist = WorkflowAuditSupport.parseStepAllowlist("disable-client");
        assertTrue(WorkflowAuditSupport.isStepAllowed(allowlist, "disable-client"));
        assertTrue(WorkflowAuditSupport.isStepAllowed(allowlist, "Disable-Client"));
        assertFalse(WorkflowAuditSupport.isStepAllowed(allowlist, "delete-user"));
    }

    @Test
    void resourceBindingMapsUsersAndClients() {
        assertEquals(
                new WorkflowAuditSupport.ResourceBinding(org.keycloak.events.admin.ResourceType.USER, "users"),
                WorkflowAuditSupport.resourceBinding(org.keycloak.models.workflow.ResourceType.USERS).orElseThrow());
        assertEquals(
                new WorkflowAuditSupport.ResourceBinding(org.keycloak.events.admin.ResourceType.CLIENT, "clients"),
                WorkflowAuditSupport.resourceBinding(org.keycloak.models.workflow.ResourceType.CLIENTS).orElseThrow());
        assertTrue(WorkflowAuditSupport.resourceBinding(
                org.keycloak.models.workflow.ResourceType.valueOf("USERS")).isPresent());
    }

    @Test
    void truncateAppendsEllipsisWhenNeeded() {
        assertEquals("abcde...", WorkflowAuditSupport.truncate("abcdef", 5));
        assertEquals("ab...", WorkflowAuditSupport.truncate("abcdef", 2));
        assertEquals("abc", WorkflowAuditSupport.truncate("abc", 5));
        assertNull(WorkflowAuditSupport.truncate(null, 5));
    }

    @Test
    void sanitizeDetailValueCollapsesWhitespace() {
        assertEquals("a b", WorkflowAuditSupport.sanitizeDetailValue("a\n\t  b", 400));
        assertNull(WorkflowAuditSupport.sanitizeDetailValue("   ", 400));
    }

    @Test
    void multivaluedMapToPlainFlattensSingleValues() {
        MultivaluedHashMap<String, String> map = new MultivaluedHashMap<>();
        map.putSingle("role", "admin");
        map.add("groups", "g1");
        map.add("groups", "g2");

        Map<String, Object> plain = WorkflowAuditSupport.multivaluedMapToPlain(map);
        assertEquals("admin", plain.get("role"));
        assertEquals(List.of("g1", "g2"), plain.get("groups"));
    }
}
