/*=====================================================================================
            CyberShield – Cybersecurity Incident & Threat Monitoring System
=======================================================================================*/

CREATE DATABASE CyberShield
GO
USE CyberShield
GO

/*============================================================================================
                                CREATED EMPLOYEES TABLE
=============================================================================================*/

CREATE TABLE Employees(
    E_id INT PRIMARY KEY IDENTITY(1,1),
    E_name VARCHAR(100) NOT NULL,
    E_email VARCHAR(100) UNIQUE NOT NULL,
    E_Department VARCHAR(50),
    E_JobRole VARCHAR(50),
    joining_date DATE DEFAULT GETDATE(),
    employee_status VARCHAR(20) DEFAULT 'Active'
)

/*============================================================================================
                                CREATED SYSTEM TABLE
=============================================================================================*/
CREATE TABLE Systems(
    S_id INT PRIMARY KEY IDENTITY(1,1),
    S_name VARCHAR(100) NOT NULL,
    S_type VARCHAR(50),
    ip_address VARCHAR(45) UNIQUE NOT NULL,
    operating_system VARCHAR(50),
    location VARCHAR(100),
    S_status VARCHAR(20) DEFAULT 'Active'
)

/*============================================================================================
                                CREATED THREADTYPE TABLE
=============================================================================================*/
CREATE TABLE ThreatTypes(
    TT_id INT PRIMARY KEY IDENTITY(1,1),
    TT_name VARCHAR(100) NOT NULL UNIQUE,
    threat_category VARCHAR(50),
    threat_description VARCHAR(255),
    risk_level VARCHAR(20) NOT NULL
        CHECK (risk_level IN ('Low', 'Medium', 'High', 'Critical'))
)

/*============================================================================================
                                CREATED INCIDENTS TABLE
=============================================================================================*/
CREATE TABLE Incidents(
    I_id INT PRIMARY KEY IDENTITY(1,1),
    I_title VARCHAR(150) NOT NULL,
    TT_id INT NOT NULL,
    S_id INT NOT NULL,
    reported_by INT NOT NULL,
    incident_description VARCHAR(500),
    severity VARCHAR(20) NOT NULL,
    incident_status VARCHAR(30) DEFAULT 'Open',
    reported_date DATETIME DEFAULT GETDATE(),
    resolved_date DATETIME,

    CONSTRAINT FK_Incidents_ThreatTypes
        FOREIGN KEY (TT_id)
        REFERENCES ThreatTypes(TT_id),

    CONSTRAINT FK_Incidents_Systems
        FOREIGN KEY (S_id)
        REFERENCES Systems(S_id),

    CONSTRAINT FK_Incidents_Employees
        FOREIGN KEY (reported_by)
        REFERENCES Employees(E_id),

    CONSTRAINT CHK_Incident_Severity
        CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),

    CONSTRAINT CHK_Incident_Status
        CHECK (incident_status IN ('Open', 'In Progress', 'Resolved', 'Closed'))
)

/*============================================================================================
                                CREATED INCIDENTS LOGS TABLE
=============================================================================================*/
CREATE TABLE IncidentLogs(
    log_id INT PRIMARY KEY IDENTITY(1,1),
    I_id INT NOT NULL,
    updated_by INT NOT NULL,
    action_taken VARCHAR(255) NOT NULL,
    previous_status VARCHAR(30),
    new_status VARCHAR(30),
    log_date DATETIME DEFAULT GETDATE(),

    CONSTRAINT FK_IncidentLogs_Incidents
        FOREIGN KEY (I_id)
        REFERENCES Incidents(I_id),

    CONSTRAINT FK_IncidentLogs_Employees
        FOREIGN KEY (updated_by)
        REFERENCES Employees(E_id)
)
/*============================================================================================
                                CREATED ThreatIntelligence TABLE
=============================================================================================*/
CREATE TABLE ThreatIntelligence(
    indicator_id INT PRIMARY KEY IDENTITY(1,1),
    indicator_value VARCHAR(255) NOT NULL UNIQUE,
    indicator_type VARCHAR(30) NOT NULL,
    threat_name VARCHAR(100),
    source VARCHAR(100),
    confidence_score INT,
    date_identified DATE DEFAULT GETDATE(),

    CONSTRAINT CHK_Indicator_Type
        CHECK (indicator_type IN ('IP Address', 'Domain', 'File Hash', 'URL')),

    CONSTRAINT CHK_Confidence_Score
        CHECK (confidence_score BETWEEN 0 AND 100)
)
/*============================================================================================
                                CREATED IncidentAssignments TABLE
=============================================================================================*/
CREATE TABLE IncidentAssignments(
    assignment_id INT PRIMARY KEY IDENTITY(1,1),
    I_id INT NOT NULL,
    E_id INT NOT NULL,
    assigned_date DATETIME DEFAULT GETDATE(),
    assignment_role VARCHAR(50),
    assignment_status VARCHAR(30) DEFAULT 'Assigned',

    CONSTRAINT FK_IncidentAssignments_Incidents
        FOREIGN KEY (I_id)
        REFERENCES Incidents(I_id),

    CONSTRAINT FK_IncidentAssignments_Employees
        FOREIGN KEY (E_id)
        REFERENCES Employees(E_id),

    CONSTRAINT UQ_IncidentAssignments
        UNIQUE (I_id, E_id),

    CONSTRAINT CHK_Assignment_Status
        CHECK (assignment_status IN ('Assigned', 'Working', 'Completed'))
)
/*============================================================================================
                              INSERTED EMPLOYEES TABLE VALUE
=============================================================================================*/
INSERT INTO Employees
(E_name, E_email, E_Department, E_JobRole, joining_date, employee_status)
VALUES
('Aarav Sharma', 'aarav@cybershield.com', 'IT Security', 'Security Analyst', '2024-01-15', 'Active'),
('Priya Verma', 'priya@cybershield.com', 'Cybersecurity', 'SOC Analyst', '2023-06-20', 'Active'),
('Rahul Mehta', 'rahul@cybershield.com', 'IT Security', 'Security Engineer', '2022-11-10', 'Active'),
('Neha Singh', 'neha@cybershield.com', 'Network Security', 'Network Analyst', '2024-03-05', 'Active'),
('Karan Gupta', 'karan@cybershield.com', 'Cybersecurity', 'Incident Responder', '2023-09-12', 'Active'),
('Ananya Roy', 'ananya@cybershield.com', 'IT Security', 'Security Manager', '2021-04-18', 'Active'),
('Rohan Das', 'rohan@cybershield.com', 'IT Support', 'System Administrator', '2025-01-08', 'Active'),
('Isha Kapoor', 'isha@cybershield.com', 'Cybersecurity', 'Threat Intelligence Analyst', '2024-07-22', 'Active')

-- View inserted employees
SELECT * FROM Employees

/*============================================================================================
                              INSERTED SYSTEM TABLE VALUE
=============================================================================================*/
INSERT INTO Systems
(S_name, S_type, ip_address, operating_system, location, S_status)
VALUES
('Main Web Server', 'Server', '192.168.1.10', 'Ubuntu Linux', 'Data Center', 'Active'),
('HR Workstation', 'Workstation', '192.168.1.21', 'Windows 11', 'HR Department', 'Active'),
('Finance Server', 'Server', '192.168.1.30', 'Windows Server 2022', 'Finance Department', 'Active'),
('Admin Laptop', 'Laptop', '192.168.1.45', 'Windows 11', 'Administration', 'Active'),
('Database Server', 'Server', '192.168.1.50', 'Ubuntu Linux', 'Data Center', 'Active'),
('Network Router', 'Network Device', '192.168.1.1', 'Cisco IOS', 'Network Room', 'Active'),
('Development PC', 'Workstation', '192.168.1.65', 'Windows 10', 'Development Department', 'Under Maintenance'),
('Backup Server', 'Server', '192.168.1.70', 'Windows Server 2019', 'Data Center', 'Active')

-- View inserted systems
SELECT * FROM Systems

/*============================================================================================
                              INSERTED THREAT TABLE VALUE
=============================================================================================*/
INSERT INTO ThreatTypes
(TT_name, threat_category, threat_description, risk_level)
VALUES
('Phishing', 'Social Engineering', 'Fraudulent emails designed to steal sensitive information', 'High'),
('Malware', 'Malicious Software', 'Software designed to damage or disrupt computer systems', 'High'),
('Ransomware', 'Malicious Software', 'Malware that encrypts files and demands payment', 'Critical'),
('Brute Force Attack', 'Authentication Attack', 'Repeated login attempts to guess passwords', 'Medium'),
('SQL Injection', 'Web Application Attack', 'Malicious SQL input used to manipulate database queries', 'Critical'),
('DDoS Attack', 'Network Attack', 'Flooding a service with excessive network traffic', 'High'),
('Insider Threat', 'Internal Security', 'Security risk caused by an authorized individual', 'High'),
('Unauthorized Access', 'Access Control', 'Accessing systems without proper permission', 'Medium')

-- View inserted threat types
SELECT * FROM ThreatTypes
 
/*============================================================================================
                              INSERTED INCIDENTS TABLE VALUE
=============================================================================================*/
INSERT INTO Incidents(
I_title, TT_id, S_id, reported_by, incident_description, severity, incident_status, reported_date, resolved_date)
VALUES
('Suspicious Email Detected', 1, 2, 1,
 'Employee received an email containing a suspicious login link.',
 'High', 'Resolved', '2026-11-01 09:30:00', '2026-11-01 14:00:00'),

('Malware Infection on Workstation', 2, 4, 2,
 'Malicious software detected during a system scan.',
 'High', 'In Progress', '2026-11-03 11:15:00', NULL),

('Ransomware Alert on Database Server', 3, 5, 3,
 'Unusual file encryption activity detected.',
 'Critical', 'Open', '2026-11-05 08:45:00', NULL),

('Repeated Failed Login Attempts', 4, 1, 4,
 'Multiple failed login attempts detected on the web server.',
 'Medium', 'Resolved', '2026-11-07 13:20:00', '2026-11-07 15:30:00'),

('SQL Injection Attempt', 5, 1, 5,
 'Suspicious SQL queries detected in application logs.',
 'Critical', 'In Progress', '2026-11-09 10:00:00', NULL),

('Network Traffic Flooding', 6, 6, 6,
 'Unusual increase in incoming network traffic.',
 'High', 'Open', '2026-11-11 16:40:00', NULL),

('Unauthorized Employee Access', 8, 3, 7,
 'Unauthorized access attempt detected on finance server.',
 'Medium', 'Closed', '2026-11-13 12:10:00', '2026-11-13 17:00:00'),

('Suspicious Internal Data Transfer', 7, 5, 8,
 'Large volume of data transferred outside normal working hours.',
 'High', 'Open', '2026-11-15 22:30:00', NULL),

('Phishing Email Reported', 1, 2, 1,
 'Employee reported another suspicious email attachment.',
 'High', 'In Progress', '2026-11-17 09:00:00', NULL),

('Brute Force Attack on Server', 4, 3, 3,
 'Repeated password guessing attempts detected.',
 'Medium', 'Resolved', '2026-11-19 07:45:00', '2026-11-19 10:15:00')

-- View inserted incidents
SELECT * FROM Incidents

/*============================================================================================
                              INSERTED INCIDENT LOGS TABLE VALUE
=============================================================================================*/
INSERT INTO IncidentLogs (I_id, updated_by, action_taken, previous_status, new_status, log_date)
VALUES
(1, 2, 'Suspicious email investigated and removed.', 'Open', 'Resolved', '2026-11-01 14:00:00'),
(2, 5, 'Malware scan initiated on affected workstation.', 'Open', 'In Progress', '2026-11-03 12:00:00'),
(3, 3, 'Ransomware activity detected. Investigation pending.', NULL, 'Open', '2026-11-05 09:00:00'),
(4, 4, 'Blocked suspicious login attempts.', 'Open', 'Resolved', '2026-11-07 15:30:00'),
(5, 1, 'Analyzing suspicious SQL queries.', 'Open', 'In Progress', '2026-11-09 11:00:00'),
(6, 6, 'Monitoring unusual network traffic.', NULL, 'Open', '2026-11-11 17:00:00'),
(7, 7, 'Unauthorized access revoked and incident closed.', 'Open', 'Closed', '2026-11-13 17:00:00'),
(8, 8, 'Investigating unusual data transfer activity.', NULL, 'Open', '2026-11-15 23:00:00'),
(9, 2, 'Suspicious attachment isolated for analysis.', 'Open', 'In Progress', '2026-11-17 10:00:00'),
(10, 3, 'Blocked repeated login attempts.', 'Open', 'Resolved', '2026-11-19 10:15:00')

-- View incident logs
SELECT * FROM IncidentLogs;

/*============================================================================================
                              INSERTED THREAT ITELLIGENE TABLE VALUE
=============================================================================================*/
INSERT INTO ThreatIntelligence (indicator_value, indicator_type, threat_name, source, confidence_score, date_identified)
VALUES
('185.220.101.45', 'IP Address', 'Suspicious Network Activity', 'Threat Intelligence Feed', 95, '2026-11-01'),
('malicious-example.com', 'Domain', 'Phishing Campaign', 'Internal SOC Report', 90, '2026-11-03'),
('a1b2c3d4e5f678901234567890abcdef', 'File Hash', 'Known Malware', 'Malware Analysis Database', 98, '2026-11-05'),
('suspicious-login.example', 'URL', 'Credential Theft', 'Security Monitoring Tool', 85, '2026-11-07'),
('103.45.67.89', 'IP Address', 'Brute Force Source', 'Firewall Logs', 88, '2026-11-09'),
('fake-update.example', 'Domain', 'Malware Distribution', 'Threat Intelligence Feed', 92, '2026-11-11'),
('9f8e7d6c5b4a32109876543210abcdef', 'File Hash', 'Ransomware Sample', 'Malware Analysis Database', 99, '2026-11-13'),
('login-verify.example', 'URL', 'Phishing Website', 'Internal SOC Report', 94, '2026-11-15')

-- View threat intelligence records
SELECT * FROM ThreatIntelligence

/*============================================================================================
                              INSERTED INCIDENT ASSIGNMENT TABLE VALUE
=============================================================================================*/
INSERT INTO IncidentAssignments
(I_id, E_id, assigned_date, assignment_role, assignment_status)
VALUES
(1, 2, '2026-11-01 10:00:00', 'Lead Analyst', 'Completed'),
(1, 5, '2026-11-01 10:15:00', 'Investigator', 'Completed'),
(2, 5, '2026-11-03 12:00:00', 'Lead Analyst', 'Working'),
(2, 1, '2026-11-03 12:30:00', 'Investigator', 'Working'),
(3, 3, '2026-11-05 09:00:00', 'Lead Analyst', 'Working'),
(3, 6, '2026-11-05 09:30:00', 'Security Manager', 'Assigned'),
(4, 4, '2026-11-07 14:00:00', 'Lead Analyst', 'Completed'),
(5, 1, '2026-11-09 11:00:00', 'Lead Analyst', 'Working'),
(5, 3, '2026-11-09 11:30:00', 'Investigator', 'Working'),
(6, 4, '2026-11-11 17:00:00', 'Lead Analyst', 'Assigned'),
(6, 6, '2026-11-11 17:15:00', 'Security Manager', 'Assigned'),
(7, 7, '2026-11-13 13:00:00', 'System Investigator', 'Completed'),
(8, 8, '2026-11-15 23:00:00', 'Lead Analyst', 'Working'),
(8, 5, '2026-11-15 23:15:00', 'Investigator', 'Working'),
(9, 2, '2026-11-17 10:00:00', 'Lead Analyst', 'Working'),
(10, 3, '2026-11-19 08:00:00', 'Lead Analyst', 'Completed')

-- View assignments
SELECT * FROM IncidentAssignments

/*========================================================================================================
                                           USING JOIN
=========================================================================================================*/

--INNER JOIN
SELECT
    I.I_id,
    I.I_title,
    E.E_name AS ReportedBy,
    T.TT_name AS ThreatType,
    S.S_name AS AffectedSystem,
    I.severity,
    I.incident_status
FROM Incidents I
INNER JOIN Employees E
    ON I.reported_by = E.E_id
INNER JOIN ThreatTypes T
    ON I.TT_id = T.TT_id
INNER JOIN Systems S
    ON I.S_id = S.S_id

-- LEFT JOIN
SELECT
    E.E_id,
    E.E_name,
    I.I_id,
    I.I_title,
    I.severity
FROM Employees E
LEFT JOIN Incidents I
    ON E.E_id = I.reported_by

-- RIGHT JOIN
SELECT
    E.E_id,
    E.E_name,
    I.I_id,
    I.I_title,
    I.severity
FROM Incidents I
RIGHT JOIN Employees E
    ON I.reported_by = E.E_id

-- OUTER JOIN
SELECT
    E.E_id,
    E.E_name,
    I.I_id,
    I.I_title,
    I.severity
FROM Employees E
FULL OUTER JOIN Incidents I
    ON E.E_id = I.reported_by

-- CROSS JOIN
SELECT
    E.E_name,
    S.S_name,
    S.S_type
FROM Employees E
CROSS JOIN Systems S

-- SELF JOIN
SELECT
    E1.E_name AS Employee1,
    E2.E_name AS Employee2,
    E1.E_Department
FROM Employees E1
INNER JOIN Employees E2
    ON E1.E_Department = E2.E_Department
    AND E1.E_id < E2.E_id

/*========================================================================================================
                                           CLAUSES
=========================================================================================================*/
-- 1. WHERE CLAUSE
SELECT * FROM Incidents
WHERE severity = 'Critical'
-- OR (WITH WHERE AND LIKE OPERATOR)
SELECT * FROM Incidents
WHERE I_title LIKE '%Malware%'


-- 2. ORDER BY CLAUSE
SELECT * FROM Employees
ORDER BY E_name ASC
-- OR
SELECT TOP 5 * FROM Incidents
ORDER BY reported_date DESC


-- 3. GROUP BY CLAUSE
SELECT severity, COUNT(*) AS TotalIncidents
FROM Incidents
GROUP BY severity
-- OR
SELECT incident_status, COUNT(*) AS TotalIncidents
FROM Incidents
GROUP BY incident_status


-- 4. HAVING CLAUSE
SELECT E_Department, COUNT(*) AS TotalEmployees
FROM Employees
GROUP BY E_Department
HAVING COUNT(*) > 1
-- OR
SELECT severity, COUNT(*) AS TotalIncidents
FROM Incidents
GROUP BY severity
HAVING COUNT(*) > 2

/*========================================================================================================
                                           AGGREGATE FUNCTIONS
=========================================================================================================*/
-- 1. COUNT
SELECT COUNT(*) AS TotalEmployees
FROM Employees

-- 2. MAX
SELECT MAX(confidence_score) AS HighestConfidence
FROM ThreatIntelligence

-- 3. MIN
SELECT MIN(reported_date) AS FirstIncident
FROM Incidents

-- 4. AVG
SELECT AVG(confidence_score) AS AverageConfidence
FROM ThreatIntelligence

-- 5. SUM
SELECT SUM(confidence_score) AS TotalConfidenceScore
FROM ThreatIntelligence

/*========================================================================================================
                                           SUBQUERIES
=========================================================================================================*/
SELECT * FROM Employees
WHERE E_id IN (
    SELECT reported_by
    FROM Incidents
)

-- OR
SELECT * FROM ThreatIntelligence
WHERE confidence_score > (
    SELECT AVG(confidence_score)
    FROM ThreatIntelligence
)

/*========================================================================================================
                                           CASE STATEMENT
=========================================================================================================*/
SELECT I_id, I_title, severity,
    CASE severity
        WHEN 'Critical' THEN 'Immediate Action Required'
        WHEN 'High' THEN 'Urgent Attention'
        WHEN 'Medium' THEN 'Moderate Attention'
        WHEN 'Low' THEN 'Low Priority'
        ELSE 'Unknown'
    END AS SeverityDescription
FROM Incidents


/*========================================================================================================
                                           VIEW
=========================================================================================================*/
CREATE VIEW vw_HighRiskIncidents
AS
SELECT I_id, I_title, severity, incident_status, reported_date
FROM Incidents
WHERE severity IN ('Critical', 'High')

SELECT * FROM vw_HighRiskIncidents

DROP VIEW vw_HighRiskIncidents


/*========================================================================================================
                                           BATCHES
=========================================================================================================*/
-- 1. Anonymous Batch
SELECT * FROM Employees;

SELECT * FROM Incidents;

SELECT COUNT(*) AS TotalEmployees
FROM Employees;


-- 2. Named / Database Objects
    -- A. TRIGGER
CREATE TRIGGER trg_IncidentStatusAudit
ON Incidents
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON
    INSERT INTO IncidentLogs(
        I_id,
        updated_by,
        action_taken,
        previous_status,
        new_status
    )
    SELECT
        I.I_id,
        I.reported_by,
        'Incident status updated',
        D.incident_status,
        I.incident_status
    FROM inserted I
    INNER JOIN deleted D
        ON I.I_id = D.I_id
    WHERE I.incident_status <> D.incident_status;
END;
GO

    -- B. Stored Procedure (SP)
CREATE PROCEDURE sp_GetEmployees
AS
BEGIN
    SELECT * FROM Employees
END
GO

EXEC sp_GetEmployees
GO

-- OR
CREATE PROCEDURE sp_GetIncidentsBySeverity
    @severity VARCHAR(20)
AS
BEGIN
    SELECT
        I_id,
        I_title,
        severity,
        incident_status,
        reported_date
    FROM Incidents
    WHERE severity = @severity
END
GO

EXEC sp_GetIncidentsBySeverity @severity = 'High'
GO


    -- C. User-Defined Function (UDF)
CREATE FUNCTION fn_TotalEmployees()
RETURNS INT
AS
BEGIN
    DECLARE @Total INT;
    SELECT @Total = COUNT(*) FROM Employees
    RETURN @Total
END

SELECT dbo.fn_TotalEmployees() AS TotalEmployees

/*========================================================================================================
                                           INDEXES
=========================================================================================================*/
-- 1. Non-Clustered Index
CREATE NONCLUSTERED INDEX IX_Incidents_Severity
ON Incidents(severity)


-- 2. Clustered Index
EXEC sp_helpindex 'Incidents'


DROP INDEX IX_Incidents_Severity
ON Incidents

/*========================================================================================================
                                           WINDOW FUNCTION
=========================================================================================================*/
SELECT I_id, I_title, severity,
    RANK() OVER (
        ORDER BY
            CASE severity
                WHEN 'Critical' THEN 1
                WHEN 'High' THEN 2
                WHEN 'Medium' THEN 3
                WHEN 'Low' THEN 4
            END
    ) AS Incident_Rank
FROM Incidents


/*=========================================================================================================
                                            END
==========================================================================================================*/