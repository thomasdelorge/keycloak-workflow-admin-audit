package fr.thomasdelorge.spi.workflow.audit;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.events.admin.ResourceType;

/**
 * Pure helpers shared by the audit emitter and unit tests.
 */
public final class WorkflowAuditSupport {

    public static final int MAX_ERROR_MESSAGE_LENGTH = 2000;
    public static final int MAX_DETAIL_FIELD_LENGTH = 400;

    static final List<String> ACTION_PARAM_KEYS = List.of(
            "role", "group", "attribute", "action", "subject", "message", "reason");

    public record ResourceBinding(ResourceType adminResourceType, String pathSegment) {
    }

    private WorkflowAuditSupport() {
    }

    /**
     * Empty when unset: all steps are audited. Present set restricts emission to listed provider ids.
     */
    public static Optional<Set<String>> parseStepAllowlist(String config) {
        if (config == null || config.isBlank()) {
            return Optional.empty();
        }
        Set<String> parsed = Stream.of(config.split(","))
                .map(s -> s.trim().toLowerCase(Locale.ROOT))
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
        return Optional.of(parsed);
    }

    public static boolean isStepAllowed(Optional<Set<String>> allowlist, String stepProviderId) {
        if (stepProviderId == null) {
            return false;
        }
        return allowlist
                .map(set -> set.contains(stepProviderId.toLowerCase(Locale.ROOT)))
                .orElse(true);
    }

    public static Optional<ResourceBinding> resourceBinding(org.keycloak.models.workflow.ResourceType type) {
        return switch (type) {
            case USERS -> Optional.of(new ResourceBinding(ResourceType.USER, "users"));
            case CLIENTS -> Optional.of(new ResourceBinding(ResourceType.CLIENT, "clients"));
            default -> Optional.empty();
        };
    }

    public static String truncate(String s, int max) {
        if (s == null) {
            return null;
        }
        if (s.length() <= max) {
            return s;
        }
        return s.substring(0, max) + "...";
    }

    public static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    /** Single-line friendly text for UI detail maps (Admin Console lists key/value pairs). */
    public static String sanitizeDetailValue(String value, int maxLen) {
        if (value == null) {
            return null;
        }
        String singleLine = value.replace('\r', ' ').replace('\n', ' ').replace('\t', ' ').trim();
        if (singleLine.isEmpty()) {
            return null;
        }
        String collapsed = singleLine.replaceAll(" +", " ");
        return truncate(collapsed, maxLen);
    }

    /**
     * Action-relevant step config keys (role, group, attribute, etc.). Scheduling keys such as
     * {@code after} and {@code priority} are omitted.
     */
    public static Map<String, Object> extractActionParams(MultivaluedHashMap<String, String> source) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (source == null || source.isEmpty()) {
            return out;
        }
        for (String key : ACTION_PARAM_KEYS) {
            List<String> vals = source.get(key);
            if (vals == null || vals.isEmpty()) {
                continue;
            }
            List<String> cleaned = vals.stream()
                    .filter(v -> v != null && !v.isBlank())
                    .toList();
            if (cleaned.isEmpty()) {
                continue;
            }
            if (cleaned.size() == 1) {
                out.put(key, cleaned.get(0));
            } else {
                out.put(key, new ArrayList<>(cleaned));
            }
        }
        return out;
    }

    public static String formatActionParamDetail(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof List<?> list) {
            String joined = list.stream()
                    .map(item -> item == null ? "" : String.valueOf(item).trim())
                    .filter(s -> !s.isEmpty())
                    .collect(Collectors.joining(", "));
            return joined.isEmpty() ? null : joined;
        }
        String s = String.valueOf(value).trim();
        return s.isEmpty() ? null : s;
    }

    public static Map<String, Object> multivaluedMapToPlain(MultivaluedHashMap<String, String> source) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (source == null || source.isEmpty()) {
            return out;
        }
        for (Map.Entry<String, List<String>> e : source.entrySet()) {
            List<String> vals = e.getValue();
            if (vals == null || vals.isEmpty()) {
                continue;
            }
            if (vals.size() == 1) {
                out.put(e.getKey(), vals.get(0));
            } else {
                out.put(e.getKey(), new ArrayList<>(vals));
            }
        }
        return out;
    }
}
