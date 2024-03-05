package com.genvid.keycloak.auth.device;

import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resource.RealmResourceProvider;

public class PGSProxyResourceProvider implements RealmResourceProvider {
    private final KeycloakSession session;

    public PGSProxyResourceProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {

        return new PGSProxyResource(session);
    }

    @Override
    public void close() {
    }
}
