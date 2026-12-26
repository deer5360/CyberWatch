import json;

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

def exportJsonReport(report):
    with open("report.json", "w") as file:
        json.dump(report, file, indent=4);

def exportTextReport(report):
    with open("report.txt", "w") as file:
        file.write("===== CyberWatch Security Report =====\n");
        file.write(f"Total login attempts: {report['totalLogins']}\n");
        file.write(f"Successful logins: {report['successfulLogins']}\n");
        file.write(f"Failed logins: {report['failedLogins']}\n");
        file.write(f"Unique IP addresses: {report['uniqueIps']}\n");
        file.write(f"Security alerts: {report['securityAlerts']}\n");
        file.write(f"Potential account compromises: {report['potentialCompromises']}\n");
        file.write(f"Failed login percentage: {report['failedPercentage']}%\n");
        file.write(f"Malformed log entries: {report['malformedEntries']}\n");
        file.write(f"Suspicious successful login alerts: {report['suspiciousLogins']}\n");

        file.write(f"===== Threat Severity Summary =====\n");
        file.write(f"LOW: {report['LOW']}\n");
        file.write(f"MEDIUM: {report['MEDIUM']}\n");
        file.write(f"HIGH: {report['HIGH']}\n");
        file.write(f"CRITICAL: {report['CRITICAL']}\n");

        file.write("===== Distribuited Attack Summary ====\n");
        if(report["distributedAttack"]):
            file.write("Distributed attack detected: Yes\n");
        else:
            file.write("Distributed attack detected: No\n");

        file.write("===== CyberWatch Threat Report ===== \n")
        for key,value in report["threatReport"].items():
            file.write(f"{key}: {value}\n");

def printReport(report):
    print("===== CyberWatch Security Report =====");
    print(f"Total login attempts: {report['totalLogins']}");
    print(f"Successful logins: {report['successfulLogins']}");
    print(f"Failed logins: {report['failedLogins']}");
    print(f"Unique IP addresses: {report['uniqueIps']}");
    print(f"Security alerts: {report['securityAlerts']}");
    print(f"Potential account compromises: {report['potentialCompromises']}");
    print(f"Failed login percentage: {report['failedPercentage']}%");
    print(f"Malformed log entries: {report['malformedEntries']}");
    print(f"Suspicious successful login alerts: {report['suspiciousLogins']}");

    print(f"===== Threat Severity Summary =====");
    print(f"LOW: {report['LOW']}");
    print(f"MEDIUM: {report['MEDIUM']}");
    print(f"HIGH: {report['HIGH']}");
    print(f"CRITICAL: {report['CRITICAL']}");

    print("===== Distribuited Attack Summary ====");
    if(report["distributedAttack"]):
       print("Distributed attack detected: Yes");
    else:
        print("Distributed attack detected: No");

    print("===== CyberWatch Threat Report =====")
    for key,value in report["threatReport"].items():
        print(f"{key}: {value}");
    
def parseLogs(filename):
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
    output = {
    "failed": failed,
    "malformedLogin": malformedLogin,
    "failedTimes": failedTimes,
    "sucessfulTimes": sucessfulTimes,
    "sucessful": sucessful,
    "totalLogins": totalLogins,
    "uniqueLogins": uniqueLogins,
    "loginTimes": loginTimes,
    "allFailedTimestamps": allFailedTimestamps
    };

    return output;

def analyzeThreats(logData, alertValue):
    failed = logData["failed"];
    malformedLogin = logData["malformedLogin"];
    failedTimes = logData["failedTimes"];
    sucessfulTimes = logData["sucessfulTimes"];
    sucessful = logData["sucessful"];
    totalLogins = logData["totalLogins"];
    uniqueLogins = logData["uniqueLogins"];
    loginTimes = logData["loginTimes"];
    allFailedTimestamps = logData["allFailedTimestamps"];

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


    for key, value in threatSecuirty.items():
        if(value == "LOW"):
            low += 1;
        elif(value == "MEDIUM"):
            medium += 1;
        elif(value == "HIGH"):
            high += 1;
        else:
            critical += 1;

    report = {
        "totalLogins" : totalLogins,
        "successfulLogins" : sucessfulLogins,
        "failedLogins" : failedLogins,
        "uniqueIps" : uniqueIps,
        "securityAlerts" : securityAlerts,
        "potentialCompromises" : compromisedAccounts,
        "failedPercentage" : failedPercentage,
        "malformedEntries" : malformedLogin,
        "suspiciousLogins" : susLogin,
        "LOW" : low,
        "MEDIUM" : medium,
        "HIGH" : high,
        "CRITICAL" : critical,
        "distributedAttack" : distAttack,
        "threatReport" : threatSecuirty
    };

    return report;

def main():
    logData = parseLogs(filename);


    alertValue = int(input("Enter your Alert Value: "));

    while(alertValue <= 0):
        alertValue = int(input("Enter a positive Alert Value: "));

    report = analyzeThreats(logData, alertValue);

    printReport(report);
    exportJsonReport(report);
    exportTextReport(report);

if __name__ == "__main__":
    main();