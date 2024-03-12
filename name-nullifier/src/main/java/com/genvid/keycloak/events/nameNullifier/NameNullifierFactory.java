package com.genvid.keycloak.events.nameNullifier;

import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

public class NameNullifierFactory implements EventListenerProviderFactory {
    private static final String ID = "name-nullifier";

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return new NameNullifier(session);
    }

    @Override
    public void init(Config.Scope config) {
        // NOOP
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
        // NOOP
    }

    @Override
    public String getId() {
        return ID;
    }
}
