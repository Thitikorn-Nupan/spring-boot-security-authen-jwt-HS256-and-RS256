package com.ttknp.authenjwths256andrs256.entities.business;

public record User(Integer id, String fullname, String password, String email, String authorities) {
    @Override
    public String toString() {
        final StringBuffer sb = new StringBuffer("User{");
        sb.append("id=").append(id);
        sb.append(", fullname='").append(fullname).append('\'');
        sb.append(", password='").append(password).append('\'');
        sb.append(", email='").append(email).append('\'');
        sb.append(", authorities='").append(authorities).append('\'');
        sb.append('}');
        return sb.toString();
    }
}
