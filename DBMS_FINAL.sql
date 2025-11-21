-- --- 1. Database Creation (DDL) ---
-- This command creates the database. The exact syntax might vary slightly
-- depending on your SQL engine (e.g., MySQL, PostgreSQL, SQLite).

CREATE DATABASE CyberThreatIntelligenceDB;

USE CyberThreatIntelligenceDB; -- (MySQL command)

-- --- 2. Table Creation (DDL) ---

-- Table 1: Threat_Actor
CREATE TABLE Threat_Actor (
    Actor_id VARCHAR(50) PRIMARY KEY, -- (PK) Primary Key
    name VARCHAR(255) NOT NULL,
    origin_country VARCHAR(100),
    motivation TEXT
);

-- Table 2: Campaign
CREATE TABLE Campaign (
    Campaign_id VARCHAR(50) PRIMARY KEY, -- (PK) Primary Key
    Actor_id VARCHAR(50) NOT NULL,       -- (FK) Foreign Key to Threat_Actor
    name VARCHAR(255) NOT NULL,
    start_date DATE,
    end_date DATE,
    FOREIGN KEY (Actor_id) REFERENCES Threat_Actor(Actor_id)
);

-- Table 3: Attack
CREATE TABLE Attack (
    Attack_id VARCHAR(50) PRIMARY KEY, -- (PK) Primary Key
    Campaign_id VARCHAR(50) NOT NULL,  -- (FK) Foreign Key to Campaign
    date DATE,
    method VARCHAR(255),
    severity VARCHAR(50),
    FOREIGN KEY (Campaign_id) REFERENCES Campaign(Campaign_id)
);

-- Table 4: Target
CREATE TABLE Target (
    target_id VARCHAR(50) PRIMARY KEY, -- (PK) Primary Key
    organization VARCHAR(255) NOT NULL,
    sector VARCHAR(100),
    country VARCHAR(100)
);

-- Table 5: Vulnerability
CREATE TABLE Vulnerability (
    vuln_id VARCHAR(50) PRIMARY KEY, -- (PK) Primary Key
    cve_id VARCHAR(50) UNIQUE,       -- Common Vulnerabilities and Exposures ID
    description TEXT,
    severity_score DECIMAL(3, 1)     -- Assuming a score like CVSS (0.0 to 10.0)
);

-- Table 6: Malware/Tool
CREATE TABLE Malware_Tool (
    Malware_id VARCHAR(50) PRIMARY KEY, -- (PK) Primary Key
    name VARCHAR(255) NOT NULL,
    type VARCHAR(100),
    hash_signature VARCHAR(255) UNIQUE
);

-- Table 7: Indicator
CREATE TABLE Indicator (
    Indicator_id VARCHAR(50) PRIMARY KEY, -- (PK) Primary Key
    Malware_id VARCHAR(50),               -- (FK) Foreign Key to Malware/Tool
    type VARCHAR(100) NOT NULL,           -- e.g., IP, Domain, File Hash, URL
    value VARCHAR(512) UNIQUE NOT NULL,
    first_seen DATE,
    FOREIGN KEY (Malware_id) REFERENCES Malware_Tool(Malware_id)
);

-- Table 8: Report
CREATE TABLE Report (
    Report_id VARCHAR(50) PRIMARY KEY, -- (PK) Primary Key
    title VARCHAR(255) NOT NULL,
    date DATE,
    source VARCHAR(255)
);

-- --- 3. Junction/Associative Tables (for Many-to-Many relationships) ---

-- Junction 1: Attack_Targets (Attack N:M Target)
CREATE TABLE Attack_Targets (
    Attack_id VARCHAR(50),
    target_id VARCHAR(50),
    PRIMARY KEY (Attack_id, target_id),
    FOREIGN KEY (Attack_id) REFERENCES Attack(Attack_id),
    FOREIGN KEY (target_id) REFERENCES Target(target_id)
);

-- Junction 2: Attack_Exploits_Vulnerability (Attack N:M Vulnerability)
CREATE TABLE Attack_Exploits_Vulnerability (
    Attack_id VARCHAR(50),
    vuln_id VARCHAR(50),
    PRIMARY KEY (Attack_id, vuln_id),
    FOREIGN KEY (Attack_id) REFERENCES Attack(Attack_id),
    FOREIGN KEY (vuln_id) REFERENCES Vulnerability(vuln_id)
);

-- Junction 3: Campaign_Searches_Indicator (Campaign N:M Indicator)
CREATE TABLE Campaign_Searches_Indicator (
    Campaign_id VARCHAR(50),
    Indicator_id VARCHAR(50),
    PRIMARY KEY (Campaign_id, Indicator_id),
    FOREIGN KEY (Campaign_id) REFERENCES Campaign(Campaign_id),
    FOREIGN KEY (Indicator_id) REFERENCES Indicator(Indicator_id)
);

-- Junction 4: Attack_Uses_Malware_Tool (Attack N:M Malware/Tool)
CREATE TABLE Attack_Uses_Malware_Tool (
    Attack_id VARCHAR(50),
    Malware_id VARCHAR(50),
    PRIMARY KEY (Attack_id, Malware_id),
    FOREIGN KEY (Attack_id) REFERENCES Attack(Attack_id),
    FOREIGN KEY (Malware_id) REFERENCES Malware_Tool(Malware_id)
);

-- Junction 5: Indicator_Documented_In_Report (Indicator N:M Report)
CREATE TABLE Indicator_Documented_In_Report (
    Indicator_id VARCHAR(50),
    Report_id VARCHAR(50),
    PRIMARY KEY (Indicator_id, Report_id),
    FOREIGN KEY (Indicator_id) REFERENCES Indicator(Indicator_id),
    FOREIGN KEY (Report_id) REFERENCES Report(Report_id)
);

-- --- 4. Data Insertion (DML) ---

-- Threat_Actor
INSERT INTO Threat_Actor (Actor_id, name, origin_country, motivation)
VALUES
('TA_001', 'APT-X', 'China', 'Espionage and Intellectual Property Theft'),
('TA_002', 'Lazarus Group', 'North Korea', 'Financial Gain and Sabotage');

-- Campaign
INSERT INTO Campaign (Campaign_id, Actor_id, name, start_date, end_date)
VALUES
('C_101', 'TA_001', 'Operation Red Dawn', '2025-01-15', '2025-03-30'),
('C_102', 'TA_002', 'Global Heist 2025', '2025-06-01', NULL);

-- Attack
INSERT INTO Attack (Attack_id, Campaign_id, date, method, severity)
VALUES
('A_201', 'C_101', '2025-02-20', 'Spear Phishing with zero-day', 'High'),
('A_202', 'C_102', '2025-06-10', 'Supply Chain Compromise', 'Critical');

-- Target
INSERT INTO Target (target_id, organization, sector, country)
VALUES
('T_301', 'AeroCorp Inc.', 'Aerospace', 'USA'),
('T_302', 'Global Bank PLC', 'Financial', 'UK');

-- Vulnerability
INSERT INTO Vulnerability (vuln_id, cve_id, description, severity_score)
VALUES
('V_401', 'CVE-2024-4567', 'Remote Code Execution in Web Server', 9.8),
('V_402', 'CVE-2025-0101', 'SQL Injection in Legacy App', 7.5);

-- Malware/Tool
INSERT INTO Malware_Tool (Malware_id, name, type, hash_signature)
VALUES
('M_501', 'RedShell Backdoor', 'Remote Access Trojan (RAT)', 'a1b2c3d4e5f67890abcdef1234567890'),
('M_502', 'Wiper_X', 'Wiper', 'b2c3d4e5f67890abcdef1234567890a1');

-- Indicator
INSERT INTO Indicator (Indicator_id, Malware_id, type, value, first_seen)
VALUES
('I_601', 'M_501', 'IP Address', '192.168.1.100', '2025-02-18'),
('I_602', NULL, 'Domain', 'malicious-c2.com', '2025-06-05');

-- Report
INSERT INTO Report (Report_id, title, date, source)
VALUES
('R_701', 'Deep Dive into Operation Red Dawn', '2025-04-10', 'Security Vendor X'),
('R_702', 'Financial Sector Threats Q2 2025', '2025-07-01', 'Industry Consortium');

-- Junction Table Data (Examples of relationships)
INSERT INTO Attack_Targets (Attack_id, target_id) VALUES ('A_201', 'T_301');
INSERT INTO Attack_Exploits_Vulnerability (Attack_id, vuln_id) VALUES ('A_201', 'V_401');
INSERT INTO Attack_Uses_Malware_Tool (Attack_id, Malware_id) VALUES ('A_201', 'M_501');
INSERT INTO Campaign_Searches_Indicator (Campaign_id, Indicator_id) VALUES ('C_101', 'I_601');
INSERT INTO Indicator_Documented_In_Report (Indicator_id, Report_id) VALUES ('I_601', 'R_701');

SELECT
    T.name AS Actor_Name,
    COUNT(A.Attack_id) AS Total_Attacks
FROM
    Threat_Actor T
JOIN
    Campaign C ON T.Actor_id = C.Actor_id
JOIN
    Attack A ON C.Campaign_id = A.Campaign_id
GROUP BY
    T.name
ORDER BY
    Total_Attacks DESC;
    
SELECT
    V.cve_id,
    V.description,
    V.severity_score
FROM
    Vulnerability V
JOIN
    Attack_Exploits_Vulnerability AEV ON V.vuln_id = AEV.vuln_id
WHERE
    V.severity_score >= 9.0
GROUP BY
    V.cve_id, V.description, V.severity_score
ORDER BY
    V.severity_score DESC;
    
SELECT
    MT.name AS Malware_Tool_Name,
    MT.type AS Tool_Type,
    COUNT(AUMT.Attack_id) AS Number_of_Attacks_Using_It
FROM
    Malware_Tool MT
JOIN
    Attack_Uses_Malware_Tool AUMT ON MT.Malware_id = AUMT.Malware_id
GROUP BY
    MT.name, MT.type
ORDER BY
    Number_of_Attacks_Using_It DESC
LIMIT 5;

SELECT
    A.method AS Attack_Method,
    T.sector AS Target_Sector,
    COUNT(AT.Attack_id) AS Count_of_Hits
FROM
    Attack A
JOIN
    Attack_Targets AT ON A.Attack_id = AT.Attack_id
JOIN
    Target T ON AT.target_id = T.target_id
WHERE
    A.method LIKE '%Phishing%' -- Filter for a common method
GROUP BY
    A.method, T.sector
ORDER BY
    Count_of_Hits DESC;
    
SELECT
    I.value AS Unattributed_Indicator,
    I.type AS Indicator_Type,
    I.first_seen
FROM
    Indicator I
LEFT JOIN
    Malware_Tool MT ON I.Malware_id = MT.Malware_id
WHERE
    I.Malware_id IS NULL -- Check for the NULL foreign key
ORDER BY
    I.first_seen DESC;
    
-- ========================================
-- STORED PROCEDURES (5)
-- ========================================

-- Procedure 1: Add a new attack with automatic severity escalation
DELIMITER //


CREATE PROCEDURE sp_RegisterNewAttack(
    IN p_attack_id VARCHAR(50),
    IN p_campaign_id VARCHAR(50),
    IN p_date DATE,
    IN p_method VARCHAR(255),
    IN p_severity VARCHAR(50),
    IN p_target_id VARCHAR(50)
)
BEGIN
    -- Insert the attack
    INSERT INTO Attack (Attack_id, Campaign_id, date, method, severity)
    VALUES (p_attack_id, p_campaign_id, p_date, p_method, p_severity);
    
    -- Link to target
    INSERT INTO Attack_Targets (Attack_id, target_id)
    VALUES (p_attack_id, p_target_id);
    
    SELECT CONCAT('Attack ', p_attack_id, ' registered successfully') AS Result;
END //
DELIMITER ;

-- Procedure 2: Generate Threat Report Summary
DELIMITER //


CREATE PROCEDURE sp_GenerateThreatSummary(
    IN p_start_date DATE,
    IN p_end_date DATE
)
BEGIN
    SELECT 
        TA.name AS ThreatActor,
        COUNT(DISTINCT C.Campaign_id) AS Campaigns,
        COUNT(DISTINCT A.Attack_id) AS Attacks,
        GROUP_CONCAT(DISTINCT T.sector) AS TargetedSectors,
        MAX(A.severity) AS HighestSeverity
    FROM Threat_Actor TA
    LEFT JOIN Campaign C ON TA.Actor_id = C.Actor_id
    LEFT JOIN Attack A ON C.Campaign_id = A.Campaign_id
    LEFT JOIN Attack_Targets AT ON A.Attack_id = AT.Attack_id
    LEFT JOIN Target T ON AT.target_id = T.target_id
    WHERE A.date BETWEEN p_start_date AND p_end_date
    GROUP BY TA.Actor_id, TA.name
    ORDER BY Attacks DESC;
END //
DELIMITER ;

-- Procedure 3: Link Multiple Indicators to a Campaign
DELIMITER //


CREATE PROCEDURE sp_LinkIndicatorsToCampaign(
    IN p_campaign_id VARCHAR(50),
    IN p_indicator_ids TEXT -- Comma-separated list
)
BEGIN
    DECLARE v_indicator_id VARCHAR(50);
    DECLARE v_finished INTEGER DEFAULT 0;
    DECLARE indicator_cursor CURSOR FOR 
        SELECT TRIM(value) FROM 
        (SELECT SUBSTRING_INDEX(SUBSTRING_INDEX(p_indicator_ids, ',', numbers.n), ',', -1) value
         FROM (SELECT 1 n UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5) numbers
         WHERE CHAR_LENGTH(p_indicator_ids) - CHAR_LENGTH(REPLACE(p_indicator_ids, ',', '')) >= numbers.n - 1) split_values;
    
    DECLARE CONTINUE HANDLER FOR NOT FOUND SET v_finished = 1;
    
    OPEN indicator_cursor;
    
    read_loop: LOOP
        FETCH indicator_cursor INTO v_indicator_id;
        IF v_finished = 1 THEN 
            LEAVE read_loop;
        END IF;
        
        INSERT IGNORE INTO Campaign_Searches_Indicator (Campaign_id, Indicator_id)
        VALUES (p_campaign_id, v_indicator_id);
    END LOOP;
    
    CLOSE indicator_cursor;
    SELECT CONCAT('Indicators linked to campaign ', p_campaign_id) AS Result;
END //
DELIMITER ;

-- Procedure 4: Archive Completed Campaigns
DELIMITER //


CREATE PROCEDURE sp_ArchiveCompletedCampaigns()
BEGIN
    DECLARE v_archived_count INT DEFAULT 0;
    
    -- Create archive table if not exists
    CREATE TABLE IF NOT EXISTS Campaign_Archive LIKE Campaign;
    
    -- Move completed campaigns older than 6 months
    INSERT INTO Campaign_Archive
    SELECT * FROM Campaign
    WHERE end_date IS NOT NULL 
    AND end_date < DATE_SUB(CURDATE(), INTERVAL 6 MONTH);
    
    SET v_archived_count = ROW_COUNT();
    
    SELECT CONCAT(v_archived_count, ' campaigns archived') AS Result;
END //
DELIMITER ;

-- Procedure 5: Get Vulnerability Risk Assessment
DELIMITER //


CREATE PROCEDURE sp_VulnerabilityRiskAssessment(
    IN p_min_severity DECIMAL(3,1)
)
BEGIN
    SELECT 
        V.cve_id,
        V.description,
        V.severity_score,
        COUNT(DISTINCT AEV.Attack_id) AS TimesExploited,
        COUNT(DISTINCT AT.target_id) AS AffectedTargets,
        CASE 
            WHEN V.severity_score >= 9.0 AND COUNT(DISTINCT AEV.Attack_id) > 0 THEN 'CRITICAL - Active Exploitation'
            WHEN V.severity_score >= 9.0 THEN 'CRITICAL - Not Yet Exploited'
            WHEN V.severity_score >= 7.0 AND COUNT(DISTINCT AEV.Attack_id) > 0 THEN 'HIGH - Active Exploitation'
            WHEN V.severity_score >= 7.0 THEN 'HIGH - Not Yet Exploited'
            ELSE 'MEDIUM'
        END AS RiskLevel
    FROM Vulnerability V
    LEFT JOIN Attack_Exploits_Vulnerability AEV ON V.vuln_id = AEV.vuln_id
    LEFT JOIN Attack A ON AEV.Attack_id = A.Attack_id
    LEFT JOIN Attack_Targets AT ON A.Attack_id = AT.Attack_id
    WHERE V.severity_score >= p_min_severity
    GROUP BY V.vuln_id, V.cve_id, V.description, V.severity_score
    ORDER BY V.severity_score DESC, TimesExploited DESC;
END //
DELIMITER ;


-- FUNCTIONS (5)


-- Function 1: Calculate Threat Actor Danger Score
DELIMITER //


CREATE FUNCTION fn_ThreatActorDangerScore(p_actor_id VARCHAR(50))
RETURNS DECIMAL(5,2)
DETERMINISTIC
READS SQL DATA
BEGIN
    DECLARE v_score DECIMAL(5,2) DEFAULT 0;
    DECLARE v_attack_count INT;
    DECLARE v_critical_count INT;
    
    -- Count total attacks
    SELECT COUNT(DISTINCT A.Attack_id) INTO v_attack_count
    FROM Campaign C
    JOIN Attack A ON C.Campaign_id = A.Campaign_id
    WHERE C.Actor_id = p_actor_id;
    
    -- Count critical attacks
    SELECT COUNT(DISTINCT A.Attack_id) INTO v_critical_count
    FROM Campaign C
    JOIN Attack A ON C.Campaign_id = A.Campaign_id
    WHERE C.Actor_id = p_actor_id AND A.severity = 'Critical';
    
    -- Calculate score
    SET v_score = (v_attack_count * 10) + (v_critical_count * 50);
    
    RETURN v_score;
END //
DELIMITER ;

-- Function 2: Get Campaign Duration in Days
DELIMITER //


CREATE FUNCTION fn_CampaignDuration(p_campaign_id VARCHAR(50))
RETURNS INT
DETERMINISTIC
READS SQL DATA
BEGIN
    DECLARE v_duration INT;
    DECLARE v_start DATE;
    DECLARE v_end DATE;
    
    SELECT start_date, COALESCE(end_date, CURDATE()) 
    INTO v_start, v_end
    FROM Campaign
    WHERE Campaign_id = p_campaign_id;
    
    SET v_duration = DATEDIFF(v_end, v_start);
    
    RETURN v_duration;
END //
DELIMITER ;

-- Function 3: Check if Target is High-Risk Sector
DELIMITER //


CREATE FUNCTION fn_IsHighRiskSector(p_sector VARCHAR(100))
RETURNS VARCHAR(3)
DETERMINISTIC
BEGIN
    DECLARE v_result VARCHAR(3);
    
    IF p_sector IN ('Financial', 'Healthcare', 'Energy', 'Defense', 'Government') THEN
        SET v_result = 'YES';
    ELSE
        SET v_result = 'NO';
    END IF;
    
    RETURN v_result;
END //
DELIMITER ;

-- Function 4: Count Active Campaigns for Actor
DELIMITER //


CREATE FUNCTION fn_ActiveCampaignCount(p_actor_id VARCHAR(50))
RETURNS INT
DETERMINISTIC
READS SQL DATA
BEGIN
    DECLARE v_count INT;
    
    SELECT COUNT(*) INTO v_count
    FROM Campaign
    WHERE Actor_id = p_actor_id 
    AND (end_date IS NULL OR end_date >= CURDATE());
    
    RETURN v_count;
END //
DELIMITER ;

-- Function 5: Get Malware Prevalence Score
DELIMITER //


CREATE FUNCTION fn_MalwarePrevalence(p_malware_id VARCHAR(50))
RETURNS DECIMAL(5,2)
DETERMINISTIC
READS SQL DATA
BEGIN
    DECLARE v_attack_count INT;
    DECLARE v_indicator_count INT;
    DECLARE v_score DECIMAL(5,2);
    
    -- Count attacks using this malware
    SELECT COUNT(*) INTO v_attack_count
    FROM Attack_Uses_Malware_Tool
    WHERE Malware_id = p_malware_id;
    
    -- Count indicators for this malware
    SELECT COUNT(*) INTO v_indicator_count
    FROM Indicator
    WHERE Malware_id = p_malware_id;
    
    -- Calculate prevalence score
    SET v_score = (v_attack_count * 20) + (v_indicator_count * 5);
    
    RETURN v_score;
END //
DELIMITER ;



-- TRIGGERS (5)

-- Trigger 1: Auto-log when Critical Attack is inserted
CREATE TABLE IF NOT EXISTS Attack_Alert_Log (
    log_id INT AUTO_INCREMENT PRIMARY KEY,
    attack_id VARCHAR(50),
    severity VARCHAR(50),
    alert_message TEXT,
    logged_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

DELIMITER //


CREATE TRIGGER trg_AlertOnCriticalAttack
AFTER INSERT ON Attack
FOR EACH ROW
BEGIN
    IF NEW.severity = 'Critical' THEN
        INSERT INTO Attack_Alert_Log (attack_id, severity, alert_message)
        VALUES (NEW.Attack_id, NEW.severity, 
                CONCAT('CRITICAL ALERT: New critical attack detected - ', NEW.method));
    END IF;
END //
DELIMITER ;

-- Trigger 2: Prevent deletion of Threat Actors with active campaigns
DELIMITER //


CREATE TRIGGER trg_PreventActiveThreatActorDeletion
BEFORE DELETE ON Threat_Actor
FOR EACH ROW
BEGIN
    DECLARE v_active_campaigns INT;
    
    SELECT COUNT(*) INTO v_active_campaigns
    FROM Campaign
    WHERE Actor_id = OLD.Actor_id 
    AND (end_date IS NULL OR end_date >= CURDATE());
    
    IF v_active_campaigns > 0 THEN
        SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Cannot delete Threat Actor with active campaigns';
    END IF;
END //
DELIMITER ;

-- Trigger 3: Auto-update Campaign end_date when specified
CREATE TABLE IF NOT EXISTS Campaign_History (
    history_id INT AUTO_INCREMENT PRIMARY KEY,
    campaign_id VARCHAR(50),
    old_end_date DATE,
    new_end_date DATE,
    modified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

DELIMITER //


CREATE TRIGGER trg_LogCampaignEndDateChange
AFTER UPDATE ON Campaign
FOR EACH ROW
BEGIN
    IF OLD.end_date IS NULL AND NEW.end_date IS NOT NULL THEN
        INSERT INTO Campaign_History (campaign_id, old_end_date, new_end_date)
        VALUES (NEW.Campaign_id, OLD.end_date, NEW.end_date);
    END IF;
END //
DELIMITER ;

-- Trigger 4: Validate Vulnerability Severity Score
DELIMITER //


CREATE TRIGGER trg_ValidateVulnerabilitySeverity
BEFORE INSERT ON Vulnerability
FOR EACH ROW
BEGIN
    IF NEW.severity_score < 0.0 OR NEW.severity_score > 10.0 THEN
        SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Severity score must be between 0.0 and 10.0';
    END IF;
END //
DELIMITER ;

-- Trigger 5: Auto-set first_seen date for Indicators
DELIMITER //


CREATE TRIGGER trg_AutoSetIndicatorFirstSeen
BEFORE INSERT ON Indicator
FOR EACH ROW
BEGIN
    IF NEW.first_seen IS NULL THEN
        SET NEW.first_seen = CURDATE();
    END IF;
END //
DELIMITER ;


-- ========================================
-- EXAMPLE USAGE & TESTING
-- ========================================

-- Test Procedures
CALL sp_RegisterNewAttack('A_203', 'C_101', '2025-03-15', 'DDoS Attack', 'High', 'T_302');
CALL sp_GenerateThreatSummary('2025-01-01', '2025-12-31');
CALL sp_VulnerabilityRiskAssessment(7.0);

-- Test Functions
SELECT fn_ThreatActorDangerScore('TA_001') AS DangerScore;
SELECT fn_CampaignDuration('C_101') AS DurationDays;
SELECT fn_IsHighRiskSector('Financial') AS IsHighRisk;
SELECT fn_ActiveCampaignCount('TA_002') AS ActiveCampaigns;
SELECT fn_MalwarePrevalence('M_501') AS PrevalenceScore;

-- Test Triggers (they fire automatically)
-- This will trigger the alert log:
INSERT INTO Attack (Attack_id, Campaign_id, date, method, severity)
VALUES ('A_999', 'C_101', '2025-10-30', 'Ransomware', 'Critical');

-- Check the alert log:
SELECT * FROM Attack_Alert_Log;


