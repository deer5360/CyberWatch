filename = "security.log";

def invalidTimestamp(timestamp):
    if(len(timestamp) != 8):
        return True;
    if(timestamp[2] != ':' or timestamp[5] != ':'):
        return True;
    count = 0;
    for c in timestamp:
        if(count == 2 or count == 5):
            count += 1;
            continue;
        if(not(c.isdigit())):
            return True;
        count += 1;
    if(int(timestamp[0:2]) > 23 or int(timestamp[3:5]) > 59 or int(timestamp[6:8]) > 59):
        return True;

    return False;

def convertTime(timestamp):
    hours = timestamp[0:2];
    minutes = timestamp[3:5];
    seconds = timestamp[6:8];
    intHours = int(hours) * 3600
    intMinute = int(minutes) * 60;
    intseconds = int(seconds);
    return intHours + intMinute + intseconds;

def alertLogins(timestamps, alertValues, detectionTime):
    if(len(timestamps) < alertValues):
        return False;
    for i in range(len(timestamps) - alertValues + 1):
        first = timestamps[i]
        last = timestamps[i + alertValues - 1]
        if(last - first <= detectionTime):
            return True;

    return False;

def alertMultiIpLogins(timestamps, detectionTime, alertValues):
    for i in range(len(timestamps) - 1):
        count = i;
        firstTimestamp = timestamps[i][0];
        uniqueIps = set();
        uniqueIps.add(timestamps[i][1]);
        while(len(timestamps) > count + 1 and timestamps[count+1][0] - firstTimestamp <= detectionTime):
            uniqueIps.add(timestamps[count+1][1]);
            lastTimestamp = timestamps[count+1][0]
            if(lastTimestamp - firstTimestamp <= detectionTime):    
                if(len(uniqueIps) >= 3 and count + 2 - i >= alertValues):
                    return True;
            count += 1;
    return False;

def detectCompromise(failedTimestamps, sucessfulTimestamps, alertValue):
    if(len(failedTimestamps) < alertValue):
        return False;
    for i in range(len(failedTimestamps) - alertValue + 1):
        first = failedTimestamps[i]
        last = failedTimestamps[i + alertValue - 1]
        if(last - first <= 60):
            for value in sucessfulTimestamps:
                if(0 < value - last <= 60):
                     return True;

    return False;

            

with open(filename, "r") as file:
    failed = {};
    malformedLogin = 0;
    failedTimes = {};
    sucessfulTimes = {};
    sucessful = {};
    totalLogins = 0;
    uniqueLogins = [];
    loginTimes = [];
    allFailedTimestamps = [];
    for line in file:
        if not line.strip():
            continue;
        parts = line.split()
        if(len(parts) != 3):
            malformedLogin += 1;
            continue;
        timestamp = parts[0]
        event = parts[1]
        ip = parts[2]

        if(invalidTimestamp(timestamp)):
            malformedLogin += 1;
            continue;

        if(event != "LOGIN_FAILED" and event != "LOGIN_SUCCESS"):
            malformedLogin += 1;
            continue;


        totalLogins += 1;
        loginTimes.append(convertTime(timestamp));

        if ip not in uniqueLogins:
            uniqueLogins.append(ip)

        if event == "LOGIN_FAILED":
            allFailedTimestamps.append((convertTime(timestamp),ip));
            if ip in failed:
                failed[ip] += 1
                failedTimes[ip].append(convertTime(timestamp));
            else:
                failed[ip] = 1
                failedTimes[ip] = [convertTime(timestamp)];
        else:
            if ip in sucessful:
                sucessful[ip] += 1
                sucessfulTimes[ip].append(convertTime(timestamp));
            else:
                sucessful[ip] = 1
                sucessfulTimes[ip] = [convertTime(timestamp)];


alertValue = int(input("Enter your Alert Value: "));

while(alertValue <= 0):
    alertValue = int(input("Enter a positive Alert Value: "));

securityAlerts = 0;
failedLogins = 0;

if(len(failed) > 0):
    mostFailedIp = list(failed.keys())[0];
compromisedAccounts = 0;
threatSecuirty = {};
low = 0;
medium = 0;
high = 0;
critical = 0;
for key, value in failedTimes.items():
    failedLogins += len(value);
    if(alertLogins(value, alertValue, 60)):
        print(f"[ALERT] Potential brute-force attack from {key} (at least {alertValue} failed attempts within 60 seconds)");
        securityAlerts += 1;
        if(alertLogins(value, 2*alertValue, 60)):
            threatSecuirty[key] = "HIGH";
        else:
            threatSecuirty[key] = "MEDIUM";
        if key in sucessfulTimes:
            if(detectCompromise(value, sucessfulTimes[key], alertValue)):
                threatSecuirty[key] = "CRITICAL";
                print(f"[CRITICAL] Potential account compromise from {key}");
                compromisedAccounts +=1;
    elif(alertLogins(value, alertValue, 600)):
         print(f"[ALERT] Potential slow brute-force attack from {key} (at least {alertValue} failed attempts within 600 seconds)");
         securityAlerts+= 1;
         threatSecuirty[key] = "MEDIUM";
    else:
        threatSecuirty[key] = "LOW";
    
    if(failed[key] > failed[mostFailedIp]):
        mostFailedIp = key;

distAttack = False;
allFailedTimestamps.sort();
if(alertMultiIpLogins(allFailedTimestamps, 60, alertValue)):
    print("[ALERT] Potential distributed brute-force attack detected");
    distAttack = True;
    securityAlerts += 1;

susLogin = 0;
for key, value in sucessfulTimes.items():
    if(alertLogins(value, alertValue, 60)):
        print(f"[ALERT] Suspicious successful login activity from {key}");
        securityAlerts+=1;
        susLogin +=1;
        if key in threatSecuirty:
            if(threatSecuirty[key] != "HIGH" and threatSecuirty[key] != "CRITICAL"):
               if(threatSecuirty[key] == "LOW"):
                threatSecuirty[key] = "MEDIUM";
        else:
            threatSecuirty[key] = "MEDIUM";

sucessfulLogins = 0;
for key,value in sucessful.items():
    sucessfulLogins += value;

if(totalLogins == 0):
    failedPercentage = 0;
else:
    failedPercentage = (failedLogins/totalLogins) * 100;

print("\n");
uniqueIps = len(uniqueLogins);

print("===== CyberWatch Security Report =====");
print(f"Total login attempts: {totalLogins}");
print(f"Successful logins: {sucessfulLogins}");
print(f"Failed logins: {failedLogins}");
print(f"Unique IP addresses: {uniqueIps}");
print(f"Security alerts: {securityAlerts}");
print(f"Potential account compromises: {compromisedAccounts}");
print(f"Failed login percentage: {failedPercentage}%");
print(f"Malformed log entries: {malformedLogin}");
print(f"Suspicious successful login alerts: {susLogin}");

for key, value in threatSecuirty.items():
    if(value == "LOW"):
        low += 1;
    elif(value == "MEDIUM"):
        medium += 1;
    elif(value == "HIGH"):
        high += 1;
    else:
        critical += 1;

print(f"===== Threat Severity Summary =====");
print(f"LOW: {low}");
print(f"MEDIUM: {medium}");
print(f"HIGH: {high}");
print(f"CRITICAL: {critical}");

print("===== Distribuited Attack Summary ====");
if(distAttack):
    print("Distributed attack detected: Yes");
else:
    print("Distributed attack detected: No");

print("===== CyberWatch Threat Report ===== \n")
for key,value in threatSecuirty.items():
    print(f"{key}: {value}");