package com.ttknp.authenjwths256andrs256.entities.business;

public record Message(String message) {
    @Override
    public String toString() {
        final StringBuffer sb = new StringBuffer("MessageResponse{");
        sb.append("message='").append(message).append('\'');
        sb.append('}');
        return sb.toString();
    }
}