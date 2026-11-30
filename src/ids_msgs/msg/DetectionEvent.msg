builtin_interfaces/Time timestamp
string attack_type        # DOS, SENSOR_SPOOF, ROGUE_NODE, UNKNOWN
uint8 tier                # 1 or 2 (which tier detected it)
float64 confidence        # 0.0 to 1.0
string topic_name         # which topic was affected
float64 metric_value      # the measured anomaly metric
float64 threshold         # the threshold that was exceeded
string detail             # human-readable description
