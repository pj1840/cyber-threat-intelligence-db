USE CyberThreatIntelligenceDB;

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


