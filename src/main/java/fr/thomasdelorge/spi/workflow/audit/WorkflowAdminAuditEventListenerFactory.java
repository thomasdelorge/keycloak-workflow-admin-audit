package fr.thomasdelorge.spi.workflow.audit;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.keycloak.Config;
import org.keycloak.common.ClientConnection;
import org.keycloak.common.Profile;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.delegate.ClientModelLazyDelegate;
import org.keycloak.models.utils.UserModelDelegate;
import org.keycloak.models.workflow.WorkflowProviderEvent;
import org.keycloak.provider.EnvironmentDependentProviderFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.services.resources.admin.AdminAuth;

import org.jboss.logging.Logger;

/**
 * Emits {@link org.keycloak.events.admin.AdminEvent AdminEvents} when workflow steps finish on supported
 * resources (users, clients). Reacts to {@link WorkflowProviderEvent.WorkflowStepExecutedEvent} and
 * {@link WorkflowProviderEvent.WorkflowStepFailedEvent}.
 * <p>
 * Configuration (optional): {@code spi-events-listener--workflow-admin-audit--enabled},
 * {@code spi-events-listener--workflow-admin-audit--step-allowlist},
 * {@code spi-events-listener--workflow-admin-audit--include-definition-snapshot}.
 */
public final class WorkflowAdminAuditEventListenerFactory implements EventListenerProviderFactory, EnvironmentDependentProviderFactory {

    public static final String ID = "workflow-admin-audit";

    /**
     * Stable synthetic actor IDs (AuthDetails). Chosen as visually obvious "all zeros" UUIDs; avoid
     * {@code 00000000-0000-0000-0000-000000000000} (nil UUID). Unlikely to collide with real entities.
     */
    public static final String SYNTHETIC_ACTOR_USER_ID = "00000000-0000-0000-0000-000000000001";
    public static final String SYNTHETIC_ACTOR_CLIENT_ID = "00000000-0000-0000-0000-000000000002";

    private static final Logger LOG = Logger.getLogger(WorkflowAdminAuditEventListenerFactory.class);

    private volatile Optional<Set<String>> stepAllowlist = Optional.empty();
    private volatile boolean recordingEnabled = true;
    private volatile boolean includeDefinitionSnapshot = true;
    private volatile WorkflowAuditEmitter emitter = new WorkflowAuditEmitter(true);

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public boolean isGlobal() {
        return true;
    }

    @Override
    public void init(Config.Scope config) {
        recordingEnabled = config.getBoolean("enabled", true);
        stepAllowlist = WorkflowAuditSupport.parseStepAllowlist(config.get("step-allowlist"));
        includeDefinitionSnapshot = config.getBoolean("include-definition-snapshot", true);
        emitter = new WorkflowAuditEmitter(includeDefinitionSnapshot);
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        factory.register(this::onProviderEvent);
    }

    private void onProviderEvent(org.keycloak.provider.ProviderEvent event) {
        if (!recordingEnabled) {
            return;
        }
        if (event instanceof WorkflowProviderEvent.WorkflowStepExecutedEvent e) {
            handleStepFinished(WorkflowAuditEmitter.StepAuditContext.executed(e));
        } else if (event instanceof WorkflowProviderEvent.WorkflowStepFailedEvent e) {
            handleStepFinished(WorkflowAuditEmitter.StepAuditContext.failed(e));
        }
    }

    private void handleStepFinished(WorkflowAuditEmitter.StepAuditContext ctx) {
        if (!WorkflowAuditSupport.isStepAllowed(stepAllowlist, ctx.stepProviderId())) {
            return;
        }
        WorkflowProviderEvent event = ctx.event();
        Optional<WorkflowAuditSupport.ResourceBinding> binding =
                WorkflowAuditSupport.resourceBinding(event.getResourceType());
        if (binding.isEmpty()) {
            return;
        }
        KeycloakSession session = event.getKeycloakSession();
        RealmModel realm = event.getRealm();
        if (session == null || realm == null) {
            return;
        }
        try {
            emitter.emit(session, realm, ctx, binding.get());
        } catch (RuntimeException ex) {
            LOG.warnf(ex, "Failed to record workflow admin audit for realm=%s workflow=%s step=%s resource=%s",
                    realm.getName(), event.getWorkflowName(), ctx.stepProviderId(), event.getResourceId());
        }
    }

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return new WorkflowAdminAuditEventListener();
    }

    @Override
    public void close() {
    }

    @Override
    public boolean isSupported(Config.Scope config) {
        return Profile.isFeatureEnabled(Profile.Feature.WORKFLOWS);
    }

    @Override
    public List<ProviderConfigProperty> getConfigMetadata() {
        return ProviderConfigurationBuilder.create()
                .property()
                .name("enabled")
                .type("boolean")
                .defaultValue("true")
                .helpText("When false, no admin events are emitted for workflow steps.")
                .add()
                .property()
                .name("step-allowlist")
                .type("string")
                .helpText("Optional comma-separated workflow step provider IDs to audit (lowercase). When empty, all steps are audited.")
                .add()
                .property()
                .name("include-definition-snapshot")
                .type("boolean")
                .defaultValue("true")
                .helpText("When true, workflow and step definition JSON is attached to the admin event representation.")
                .add()
                .build();
    }

    /**
     * Synthetic {@link AdminAuth} so admin events get stable {@link org.keycloak.events.admin.AuthDetails}
     * without a real interactive administrator.
     */
    static final class WorkflowAuditActorAuth extends AdminAuth {

        WorkflowAuditActorAuth(RealmModel realm) {
            super(realm, null, syntheticActorUser(), syntheticActorClient());
        }

        private static UserModel syntheticActorUser() {
            return new UserModelDelegate(null) {
                @Override
                public String getId() {
                    return SYNTHETIC_ACTOR_USER_ID;
                }
            };
        }

        private static ClientModel syntheticActorClient() {
            return new ClientModelLazyDelegate.WithId(SYNTHETIC_ACTOR_CLIENT_ID, null);
        }
    }

    enum InternalClientConnection implements ClientConnection {
        INSTANCE;

        @Override
        public String getRemoteAddr() {
            return "0.0.0.0";
        }

        @Override
        public String getRemoteHost() {
            return "workflow-internal";
        }

        @Override
        public int getRemotePort() {
            return 0;
        }

        @Override
        public String getLocalAddr() {
            return "127.0.0.1";
        }

        @Override
        public int getLocalPort() {
            return 0;
        }
    }
}
