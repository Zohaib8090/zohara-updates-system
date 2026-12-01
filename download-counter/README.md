# Zohara download counter

Counts presses of the website's Download button, using the Nginx already on a server. No program to run, no database.

* Install: `sudo bash install.sh` (settings: `DOMAIN`, `ORIGIN`). Remove: `sudo bash install.sh --remove`.
* The website sends an empty `POST /hit` (`navigator.sendBeacon`); the download link still goes straight to Oracle,
  so downloads keep working if this server is down.
* Stored: the time of each hit, nothing else (`/var/log/zohara-counter/hits.log`).
* Numbers: `https://<domain>/stats`, public, updated every 5 minutes, days in UTC.
* Limits: clicks, not finished downloads; anyone who forges the request can inflate the number; blockers may hide some.
* Also open TCP 443 in the Oracle console (the instance's security list or network security group).
