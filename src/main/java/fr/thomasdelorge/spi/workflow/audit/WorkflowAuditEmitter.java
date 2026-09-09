package fr.thomasdelorge.spi.workflow.audit;

import java.util.LinkedHashMap;
import java.util.Map;

import org.keycloak.common.ClientConnection;
import org.keycloak.events.admin.OperationType;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.workflow.Workflow;
import org.keycloak.models.workflow.WorkflowProvider;
import org.keycloak.models.workflow.WorkflowProviderEvent;
import org.keycloak.models.workflow.WorkflowStep;
import org.keycloak.services.resources.admin.AdminEventBuilder;

import org.jboss.logging.Logger;

/**
 * Builds and emits admin events for finished workflow steps.
 */
final class WorkflowAuditEmitter {

    private static final Logger LOG = Logger.getLogger(WorkflowAuditEmitter.class);

    private final boolean includeDefinitionSnapshot;

    WorkflowAuditEmitter(boolean includeDefinitionSnapshot) {
        this.includeDefinitionSnapshot = includeDefinitionSnapshot;
    }

    record StepAuditContext(
            WorkflowProviderEvent event,
            String stepComponentId,
            String stepProviderId,
            boolean success,
            String errorMessage) {

        static StepAuditContext executed(WorkflowProviderEvent.WorkflowStepExecutedEvent e) {
            return new StepAuditContext(e, e.getStepId(), e.getStepProviderId(), true, null);
        }

        static StepAuditContext failed(WorkflowProviderEvent.WorkflowStepFailedEvent e) {
            return new StepAuditContext(e, e.getStepId(), e.getStepProviderId(), false, e.getErrorMessage());
        }
    }

    void emit(KeycloakSession session, RealmModel realm, StepAuditContext ctx,
              WorkflowAuditSupport.ResourceBinding binding) {
        WorkflowProviderEvent event = ctx.event();
        RealmModel previousRealm = session.getContext().getRealm();
        ClientConnection connection = WorkflowAdminAuditEventListenerFactory.InternalClientConnection.INSTANCE;
        session.getContext().setRealm(realm);
        try {
            String targetId = event.getResourceId();
            String targetName = resolveTargetName(session, realm, event.getResourceType(), targetId);

            Map<String, Object> rep = new LinkedHashMap<>();
            rep.put("origin", "workflow-engine");
            rep.put("workflow_id", event.getWorkflowId());
            rep.put("workflow_name", event.getWorkflowName());
            rep.put("execution_id", event.getExecutionId());
            rep.put("resource_type", event.getResourceType().name());
            rep.put("target_id", targetId);
            rep.put("target_user_id", targetId);
            if (targetName != null) {
                rep.put("target_name", targetName);
                if (event.getResourceType() == org.keycloak.models.workflow.ResourceType.USERS) {
                    rep.put("target_username", targetName);
                }
            }
            rep.put("step_success", ctx.success());
            rep.put("step_id", ctx.stepComponentId());
            rep.put("step_provider_id", ctx.stepProviderId());
            if (ctx.errorMessage() != null) {
                rep.put("error_message", WorkflowAuditSupport.truncate(
                        ctx.errorMessage(), WorkflowAuditSupport.MAX_ERROR_MESSAGE_LENGTH));
            }

            attachStepPayload(session, event, ctx.stepComponentId(), rep);

            AdminEventBuilder builder = new AdminEventBuilder(
                    realm,
                    new WorkflowAdminAuditEventListenerFactory.WorkflowAuditActorAuth(realm),
                    session,
                    connection);
            builder.operation(OperationType.ACTION)
                    .resource(binding.adminResourceType())
                    .resourcePath(binding.pathSegment(), targetId)
                    .representation(rep);
            addShortDetails(builder, ctx, targetId, targetName, rep);
            builder.success();
        } finally {
            session.getContext().setRealm(previousRealm);
        }
    }

    private static String resolveTargetName(KeycloakSession session, RealmModel realm,
                                            org.keycloak.models.workflow.ResourceType resourceType,
                                            String resourceId) {
        if (resourceId == null || resourceId.isBlank()) {
            return null;
        }
        try {
            return switch (resourceType) {
                case USERS -> {
                    UserModel user = session.users().getUserById(realm, resourceId);
                    if (user == null) {
                        yield null;
                    }
                    String username = user.getUsername();
                    yield (username == null || username.isBlank()) ? null : username;
                }
                case CLIENTS -> {
                    ClientModel client = session.clients().getClientById(realm, resourceId);
                    if (client == null) {
                        yield null;
                    }
                    String clientId = client.getClientId();
                    yield (clientId == null || clientId.isBlank()) ? null : clientId;
                }
                default -> null;
            };
        } catch (RuntimeException ex) {
            LOG.debugf(ex, "Could not resolve target_name for resource type=%s id=%s", resourceType, resourceId);
            return null;
        }
    }

    /**
     * Loads the step once: always extracts action params (role, group, …);
     * optional workflow/step definition JSON when {@code includeDefinitionSnapshot} is true.
     */
    private void attachStepPayload(KeycloakSession session, WorkflowProviderEvent event,
                                   String stepComponentId, Map<String, Object> rep) {
        WorkflowProvider provider = session.getProvider(WorkflowProvider.class);
        if (provider == null) {
            return;
        }
        try {
            Workflow workflow = provider.getWorkflow(event.getWorkflowId());
            if (includeDefinitionSnapshot) {
                rep.put("workflow_config", WorkflowAuditSupport.multivaluedMapToPlain(workflow.getConfig()));
            }
            WorkflowStep step = workflow.getStepById(stepComponentId);
            if (step == null) {
                if (includeDefinitionSnapshot) {
                    Map<String, Object> missing = new LinkedHashMap<>();
                    missing.put("step_id", stepComponentId);
                    missing.put("note", "Step component not found when the audit event was recorded");
                    rep.put("step_definition", missing);
                }
                return;
            }
            Map<String, Object> actionParams = WorkflowAuditSupport.extractActionParams(step.getConfig());
            rep.putAll(actionParams);
            if (includeDefinitionSnapshot) {
                rep.put("step_definition", stepToSnapshot(step));
            }
        } catch (RuntimeException ex) {
            LOG.debugf(ex, "Omitting workflow/step payload for workflowId=%s stepId=%s",
                    event.getWorkflowId(), stepComponentId);
            rep.put("definition_snapshot_error", WorkflowAuditSupport.truncate(
                    WorkflowAuditSupport.nullToEmpty(ex.getMessage()), WorkflowAuditSupport.MAX_DETAIL_FIELD_LENGTH));
        }
    }

    private static Map<String, Object> stepToSnapshot(WorkflowStep step) {
        Map<String, Object> snap = new LinkedHashMap<>();
        snap.put("step_id", step.getId());
        snap.put("uses", step.getProviderId());
        snap.put("config", WorkflowAuditSupport.multivaluedMapToPlain(step.getConfig()));
        return snap;
    }

    /**
     * Short scalar fields only; full JSON lives in {@code representation} (gated by realm admin event details).
     */
    private static void addShortDetails(AdminEventBuilder builder, StepAuditContext ctx,
                                        String targetId, String targetName, Map<String, Object> representation) {
        WorkflowProviderEvent event = ctx.event();
        builder.detail("result", ctx.success() ? "success" : "failure");
        if (!ctx.success() && ctx.errorMessage() != null) {
            String err = WorkflowAuditSupport.sanitizeDetailValue(
                    ctx.errorMessage(), WorkflowAuditSupport.MAX_ERROR_MESSAGE_LENGTH);
            if (err != null) {
                builder.detail("error", err);
            }
        }

        putDetail(builder, "workflow", event.getWorkflowName());
        putDetail(builder, "workflow_id", event.getWorkflowId());
        putDetail(builder, "execution", event.getExecutionId());
        putDetail(builder, "step", ctx.stepProviderId());
        putDetail(builder, "step_component_id", ctx.stepComponentId());
        putActionParamDetails(builder, representation);
        putDetail(builder, "target_id", targetId);
        putDetail(builder, "target_user_id", targetId);
        if (targetName != null) {
            putDetail(builder, "target_name", targetName);
            if (event.getResourceType() == org.keycloak.models.workflow.ResourceType.USERS) {
                putDetail(builder, "target_username", targetName);
            }
        }

        Object snapErr = representation.get("definition_snapshot_error");
        if (snapErr instanceof String s && !s.isBlank()) {
            builder.detail("definition_snapshot_error", s);
        }
    }

    private static void putActionParamDetails(AdminEventBuilder builder, Map<String, Object> representation) {
        for (String key : WorkflowAuditSupport.ACTION_PARAM_KEYS) {
            if (!representation.containsKey(key)) {
                continue;
            }
            putDetail(builder, key, WorkflowAuditSupport.formatActionParamDetail(representation.get(key)));
        }
    }

    private static void putDetail(AdminEventBuilder builder, String key, String value) {
        String sanitized = WorkflowAuditSupport.sanitizeDetailValue(value, WorkflowAuditSupport.MAX_DETAIL_FIELD_LENGTH);
        if (sanitized != null) {
            builder.detail(key, sanitized);
        }
    }
}
