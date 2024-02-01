package com.genvid.keycloak.auth.device;

import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resource.RealmResourceProvider;

public class DeviceProxyResourceProvider implements RealmResourceProvider {

    private final KeycloakSession session;

    public DeviceProxyResourceProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return new DeviceProxyResource(session);
    }

    @Override
    public void close() {
    }
}
