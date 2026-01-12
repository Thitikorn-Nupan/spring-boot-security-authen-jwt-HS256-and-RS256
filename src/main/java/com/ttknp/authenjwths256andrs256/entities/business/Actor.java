package com.ttknp.authenjwths256andrs256.entities.business;

import java.util.Date;

public record Actor(String aid, String fullname, Date born, String contact) {
    @Override
    public String toString() {
        final StringBuffer sb = new StringBuffer("Actor{");
        sb.append("aid='").append(aid).append('\'');
        sb.append(", fullname='").append(fullname).append('\'');
        sb.append(", born=").append(born);
        sb.append(", contact='").append(contact).append('\'');
        sb.append('}');
        return sb.toString();
    }
}
