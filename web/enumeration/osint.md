---
description: 'Open Source INTelligence: Abusing public information'
---

# OSINT

## Account Finding

When you have a username of someone and want to find more information about that username, you can try to search for that username on different social media platforms. There are also a few tools that do this for you on a lot of websites quickly.&#x20;

A popular CLI tool is [sherlock](https://github.com/sherlock-project/sherlock), where you can simply provide a username and see all the accounts that were found:

```shell-session
sherlock USERNAME [USERNAMES ...]
```

Another tool I have found to be very useful is the following site:

{% embed url="https://whatsmyname.app/" %}
Username lookup site that requests over 500 sites in a few seconds
{% endembed %}

The above web tool also shows some Google search results, as a bonus. These can be useful in finding more details about a username, and what it is associated with.&#x20;

[UserSearch](https://usersearch.com/) is another browser-based option for username research. It also brings email and phone research and premium OSINT data from multiple providers into one platform. Some username checks work without an account; full platform access requires an account and premium data is paid. Treat matching usernames as leads to corroborate rather than proof of a shared identity.

## Certificate Transparency

Certificate Transparency (CT) can be a useful tool as it provides a publicly accessible log of all issued SSL certificates for websites, including information about the **domain names** associated with the certificate. Some databases collect these logs and make them able to be queried, like Censys:

{% embed url="https://platform.censys.io/search?q=cert.fingerprint_sha256%3A+*" %}
The Certificate Transparency search page from Censys that allows complex queries
{% endembed %}

### Subdomains

Very often when setting up a new subdomain the owner will have to register a new certificate for it. Simply put in a query to Censys with a pattern like `.gitbook.com` follows to get all the subdomains of a certain root domain:

{% code title="gitbook.com subdomains" %}
```sql
cert.fingerprint_sha256: * and cert.names: ".gitbook.com" 
```
{% endcode %}

{% hint style="warning" %}
Note that these queries can take some time, as there is a lot of data to query through. Just be a little patient with these services.&#x20;
{% endhint %}
