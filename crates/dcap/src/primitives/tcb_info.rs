use serde::{Deserialize, Serialize};

/// The TCB info as Intel's service hands it out, with its signature.
#[cfg(test)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcbInfo {
    #[serde(rename = "tcbInfo")]
    pub tcb_info: TcbInfoData,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcbInfoData {
    /// `TDX` or `SGX`; version 2 has none.
    #[serde(default)]
    pub id: Option<String>,
    pub version: u32,
    #[serde(rename = "issueDate")]
    pub issue_date: String,
    #[serde(rename = "nextUpdate")]
    pub next_update: String,
    pub fmspc: String,
    #[serde(rename = "pceId")]
    pub pce_id: String,
    #[serde(rename = "tcbType")]
    pub tcb_type: u32,
    #[serde(rename = "tcbEvaluationDataNumber")]
    pub tcb_evaluation_data_number: u32,
    /// The TDX module of platforms whose module has no major version.
    #[serde(rename = "tdxModule", default)]
    pub tdx_module: Option<TdxModule>,
    #[serde(rename = "tdxModuleIdentities", default)]
    pub tdx_module_identities: Vec<TdxModuleIdentity>,
    /// Newest first.
    #[serde(rename = "tcbLevels")]
    pub tcb_levels: Vec<TcbLevel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TdxModule {
    pub mrsigner: String,
    pub attributes: String,
    #[serde(rename = "attributesMask")]
    pub attributes_mask: String,
}

/// The TDX modules of one major version: `id` is `TDX_` and the version, two hex digits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TdxModuleIdentity {
    pub id: String,
    pub mrsigner: String,
    pub attributes: String,
    #[serde(rename = "attributesMask")]
    pub attributes_mask: String,
    /// Newest first.
    #[serde(rename = "tcbLevels")]
    pub tcb_levels: Vec<TdxModuleTcbLevel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TdxModuleTcbLevel {
    pub tcb: TdxModuleTcb,
    #[serde(rename = "tcbDate")]
    pub tcb_date: String,
    #[serde(rename = "tcbStatus")]
    pub tcb_status: TcbStatus,
    #[serde(rename = "advisoryIDs", default)]
    pub advisory_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TdxModuleTcb {
    pub isvsvn: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcbLevel {
    pub tcb: Tcb,
    #[serde(rename = "tcbDate")]
    pub tcb_date: String,
    #[serde(rename = "tcbStatus")]
    pub tcb_status: TcbStatus,
    #[serde(rename = "advisoryIDs", default)]
    pub advisory_ids: Vec<String>,
}

/// What Intel says of a platform at some level of its versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcbStatus {
    UpToDate,
    SWHardeningNeeded,
    ConfigurationNeeded,
    ConfigurationAndSWHardeningNeeded,
    OutOfDate,
    OutOfDateConfigurationNeeded,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tcb {
    pub pcesvn: u32,
    /// Sixteen from version 3 on; version 2 names each in a field of its own.
    #[serde(default)]
    pub sgxtcbcomponents: Vec<TcbComponent>,
    #[serde(default)]
    pub tdxtcbcomponents: Vec<TcbComponent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcbComponent {
    pub svn: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tcb_info_v2() {
        let _: TcbInfo = serde_json::from_str(include_str!("data/tcb_info_v2.json")).unwrap();
    }

    #[test]
    fn test_tcb_info_v3() {
        let info: TcbInfo = serde_json::from_str(include_str!("data/tcb_info_v3.json")).unwrap();
        assert_eq!(info.tcb_info.id.as_deref(), Some("TDX"));
        assert_eq!(info.tcb_info.tcb_levels[0].tcb.tdxtcbcomponents.len(), 16);
    }
}
