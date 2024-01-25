package com.genvid.keycloak.auth.pgs.model;

import com.google.api.client.auth.oauth2.Credential;
import com.google.gson.annotations.Expose;

public class Player {

    @Expose
    private String playerId;

    // Hide the tokens, these are for the server side only.
    private Credential credential;

    @Expose
    private boolean visibleProfile;

    public Player() {
        playerId = "";
    }
    public String getPlayerId() {
        return playerId;
    }

    public void setPlayerId(String playerId) {
        this.playerId = playerId;
    }

    public void setCredential(Credential credential) {
        this.credential = credential;
    }

    public Credential getCredential() {
        return credential;
    }
}
