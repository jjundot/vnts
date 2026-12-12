//! Official GB/T 2260 6-digit administrative division codes (`adcode`) for China:
//! all 34 provincial-level divisions and all prefecture-level cities / autonomous
//! prefectures / leagues, used for unambiguous IP geolocation matching.

use serde::Serialize;

#[derive(Debug, Clone, Copy)]
pub struct ChinaCityDef {
    pub adcode: &'static str,
    pub name: &'static str,
    pub en: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct ChinaProvinceDef {
    pub adcode: &'static str,
    pub iso: &'static str,
    pub name: &'static str,
    pub en: &'static str,
    pub is_municipality: bool,
    pub cities: &'static [ChinaCityDef],
}

#[derive(Debug, Clone, Serialize)]
pub struct RegionCatalogCity {
    pub adcode: &'static str,
    pub name: &'static str,
    pub short_name: String,
    pub en: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegionCatalogProvince {
    pub adcode: &'static str,
    pub iso: &'static str,
    pub name: &'static str,
    pub short_name: String,
    pub en: &'static str,
    pub is_municipality: bool,
    pub cities: Vec<RegionCatalogCity>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegionCatalogGlobal {
    pub value: &'static str,
    pub name: &'static str,
    pub en: &'static str,
    pub code: &'static str,
    pub parent: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegionCatalogResponse {
    pub provinces: Vec<RegionCatalogProvince>,
    pub countries: Vec<RegionCatalogGlobal>,
}

macro_rules! city {
    ($code:expr, $name:expr, $en:expr) => {
        ChinaCityDef {
            adcode: $code,
            name: $name,
            en: $en,
        }
    };
}

pub const CHINA_PROVINCES: &[ChinaProvinceDef] = &[
    ChinaProvinceDef {
        adcode: "110000",
        iso: "BJ",
        name: "北京市",
        en: "Beijing",
        is_municipality: true,
        cities: &[],
    },
    ChinaProvinceDef {
        adcode: "120000",
        iso: "TJ",
        name: "天津市",
        en: "Tianjin",
        is_municipality: true,
        cities: &[],
    },
    ChinaProvinceDef {
        adcode: "130000",
        iso: "HE",
        name: "河北省",
        en: "Hebei",
        is_municipality: false,
        cities: &[
            city!("130100", "石家庄市", "Shijiazhuang"),
            city!("130200", "唐山市", "Tangshan"),
            city!("130300", "秦皇岛市", "Qinhuangdao"),
            city!("130400", "邯郸市", "Handan"),
            city!("130500", "邢台市", "Xingtai"),
            city!("130600", "保定市", "Baoding"),
            city!("130700", "张家口市", "Zhangjiakou"),
            city!("130800", "承德市", "Chengde"),
            city!("130900", "沧州市", "Cangzhou"),
            city!("131000", "廊坊市", "Langfang"),
            city!("131100", "衡水市", "Hengshui"),
        ],
    },
    ChinaProvinceDef {
        adcode: "140000",
        iso: "SX",
        name: "山西省",
        en: "Shanxi",
        is_municipality: false,
        cities: &[
            city!("140100", "太原市", "Taiyuan"),
            city!("140200", "大同市", "Datong"),
            city!("140300", "阳泉市", "Yangquan"),
            city!("140400", "长治市", "Changzhi"),
            city!("140500", "晋城市", "Jincheng"),
            city!("140600", "朔州市", "Shuozhou"),
            city!("140700", "晋中市", "Jinzhong"),
            city!("140800", "运城市", "Yuncheng"),
            city!("140900", "忻州市", "Xinzhou"),
            city!("141000", "临汾市", "Linfen"),
            city!("141100", "吕梁市", "Lvliang"),
        ],
    },
    ChinaProvinceDef {
        adcode: "150000",
        iso: "NM",
        name: "内蒙古自治区",
        en: "Inner Mongolia",
        is_municipality: false,
        cities: &[
            city!("150100", "呼和浩特市", "Hohhot"),
            city!("150200", "包头市", "Baotou"),
            city!("150300", "乌海市", "Wuhai"),
            city!("150400", "赤峰市", "Chifeng"),
            city!("150500", "通辽市", "Tongliao"),
            city!("150600", "鄂尔多斯市", "Ordos"),
            city!("150700", "呼伦贝尔市", "Hulunbuir"),
            city!("150800", "巴彦淖尔市", "Bayannur"),
            city!("150900", "乌兰察布市", "Ulanqab"),
            city!("152200", "兴安盟", "Hinggan"),
            city!("152500", "锡林郭勒盟", "Xilingol"),
            city!("152900", "阿拉善盟", "Alxa"),
        ],
    },
    ChinaProvinceDef {
        adcode: "210000",
        iso: "LN",
        name: "辽宁省",
        en: "Liaoning",
        is_municipality: false,
        cities: &[
            city!("210100", "沈阳市", "Shenyang"),
            city!("210200", "大连市", "Dalian"),
            city!("210300", "鞍山市", "Anshan"),
            city!("210400", "抚顺市", "Fushun"),
            city!("210500", "本溪市", "Benxi"),
            city!("210600", "丹东市", "Dandong"),
            city!("210700", "锦州市", "Jinzhou"),
            city!("210800", "营口市", "Yingkou"),
            city!("210900", "阜新市", "Fuxin"),
            city!("211000", "辽阳市", "Liaoyang"),
            city!("211100", "盘锦市", "Panjin"),
            city!("211200", "铁岭市", "Tieling"),
            city!("211300", "朝阳市", "Chaoyang"),
            city!("211400", "葫芦岛市", "Huludao"),
        ],
    },
    ChinaProvinceDef {
        adcode: "220000",
        iso: "JL",
        name: "吉林省",
        en: "Jilin",
        is_municipality: false,
        cities: &[
            city!("220100", "长春市", "Changchun"),
            city!("220200", "吉林市", "Jilin"),
            city!("220300", "四平市", "Siping"),
            city!("220400", "辽源市", "Liaoyuan"),
            city!("220500", "通化市", "Tonghua"),
            city!("220600", "白山市", "Baishan"),
            city!("220700", "松原市", "Songyuan"),
            city!("220800", "白城市", "Baicheng"),
            city!("222400", "延边朝鲜族自治州", "Yanbian"),
        ],
    },
    ChinaProvinceDef {
        adcode: "230000",
        iso: "HL",
        name: "黑龙江省",
        en: "Heilongjiang",
        is_municipality: false,
        cities: &[
            city!("230100", "哈尔滨市", "Harbin"),
            city!("230200", "齐齐哈尔市", "Qiqihar"),
            city!("230300", "鸡西市", "Jixi"),
            city!("230400", "鹤岗市", "Hegang"),
            city!("230500", "双鸭山市", "Shuangyashan"),
            city!("230600", "大庆市", "Daqing"),
            city!("230700", "伊春市", "Yichun"),
            city!("230800", "佳木斯市", "Jiamusi"),
            city!("230900", "七台河市", "Qitaihe"),
            city!("231000", "牡丹江市", "Mudanjiang"),
            city!("231100", "黑河市", "Heihe"),
            city!("231200", "绥化市", "Suihua"),
            city!("232700", "大兴安岭地区", "Daxinganling"),
        ],
    },
    ChinaProvinceDef {
        adcode: "310000",
        iso: "SH",
        name: "上海市",
        en: "Shanghai",
        is_municipality: true,
        cities: &[],
    },
    ChinaProvinceDef {
        adcode: "320000",
        iso: "JS",
        name: "江苏省",
        en: "Jiangsu",
        is_municipality: false,
        cities: &[
            city!("320100", "南京市", "Nanjing"),
            city!("320200", "无锡市", "Wuxi"),
            city!("320300", "徐州市", "Xuzhou"),
            city!("320400", "常州市", "Changzhou"),
            city!("320500", "苏州市", "Suzhou"),
            city!("320600", "南通市", "Nantong"),
            city!("320700", "连云港市", "Lianyungang"),
            city!("320800", "淮安市", "Huaian"),
            city!("320900", "盐城市", "Yancheng"),
            city!("321000", "扬州市", "Yangzhou"),
            city!("321100", "镇江市", "Zhenjiang"),
            city!("321200", "泰州市", "Taizhou"),
            city!("321300", "宿迁市", "Suqian"),
        ],
    },
    ChinaProvinceDef {
        adcode: "330000",
        iso: "ZJ",
        name: "浙江省",
        en: "Zhejiang",
        is_municipality: false,
        cities: &[
            city!("330100", "杭州市", "Hangzhou"),
            city!("330200", "宁波市", "Ningbo"),
            city!("330300", "温州市", "Wenzhou"),
            city!("330400", "嘉兴市", "Jiaxing"),
            city!("330500", "湖州市", "Huzhou"),
            city!("330600", "绍兴市", "Shaoxing"),
            city!("330700", "金华市", "Jinhua"),
            city!("330800", "衢州市", "Quzhou"),
            city!("330900", "舟山市", "Zhoushan"),
            city!("331000", "台州市", "Taizhou"),
            city!("331100", "丽水市", "Lishui"),
        ],
    },
    ChinaProvinceDef {
        adcode: "340000",
        iso: "AH",
        name: "安徽省",
        en: "Anhui",
        is_municipality: false,
        cities: &[
            city!("340100", "合肥市", "Hefei"),
            city!("340200", "芜湖市", "Wuhu"),
            city!("340300", "蚌埠市", "Bengbu"),
            city!("340400", "淮南市", "Huainan"),
            city!("340500", "马鞍山市", "Maanshan"),
            city!("340600", "淮北市", "Huaibei"),
            city!("340700", "铜陵市", "Tongling"),
            city!("340800", "安庆市", "Anqing"),
            city!("341000", "黄山市", "Huangshan"),
            city!("341100", "滁州市", "Chuzhou"),
            city!("341200", "阜阳市", "Fuyang"),
            city!("341300", "宿州市", "Suzhou"),
            city!("341500", "六安市", "Luan"),
            city!("341600", "亳州市", "Bozhou"),
            city!("341700", "池州市", "Chizhou"),
            city!("341800", "宣城市", "Xuancheng"),
        ],
    },
    ChinaProvinceDef {
        adcode: "350000",
        iso: "FJ",
        name: "福建省",
        en: "Fujian",
        is_municipality: false,
        cities: &[
            city!("350100", "福州市", "Fuzhou"),
            city!("350200", "厦门市", "Xiamen"),
            city!("350300", "莆田市", "Putian"),
            city!("350400", "三明市", "Sanming"),
            city!("350500", "泉州市", "Quanzhou"),
            city!("350600", "漳州市", "Zhangzhou"),
            city!("350700", "南平市", "Nanping"),
            city!("350800", "龙岩市", "Longyan"),
            city!("350900", "宁德市", "Ningde"),
        ],
    },
    ChinaProvinceDef {
        adcode: "360000",
        iso: "JX",
        name: "江西省",
        en: "Jiangxi",
        is_municipality: false,
        cities: &[
            city!("360100", "南昌市", "Nanchang"),
            city!("360200", "景德镇市", "Jingdezhen"),
            city!("360300", "萍乡市", "Pingxiang"),
            city!("360400", "九江市", "Jiujiang"),
            city!("360500", "新余市", "Xinyu"),
            city!("360600", "鹰潭市", "Yingtan"),
            city!("360700", "赣州市", "Ganzhou"),
            city!("360800", "吉安市", "Jian"),
            city!("360900", "宜春市", "Yichun"),
            city!("361000", "抚州市", "Fuzhou"),
            city!("361100", "上饶市", "Shangrao"),
        ],
    },
    ChinaProvinceDef {
        adcode: "370000",
        iso: "SD",
        name: "山东省",
        en: "Shandong",
        is_municipality: false,
        cities: &[
            city!("370100", "济南市", "Jinan"),
            city!("370200", "青岛市", "Qingdao"),
            city!("370300", "淄博市", "Zibo"),
            city!("370400", "枣庄市", "Zaozhuang"),
            city!("370500", "东营市", "Dongying"),
            city!("370600", "烟台市", "Yantai"),
            city!("370700", "潍坊市", "Weifang"),
            city!("370800", "济宁市", "Jining"),
            city!("370900", "泰安市", "Taian"),
            city!("371000", "威海市", "Weihai"),
            city!("371100", "日照市", "Rizhao"),
            city!("371300", "临沂市", "Linyi"),
            city!("371400", "德州市", "Dezhou"),
            city!("371500", "聊城市", "Liaocheng"),
            city!("371600", "滨州市", "Binzhou"),
            city!("371700", "菏泽市", "Heze"),
        ],
    },
    ChinaProvinceDef {
        adcode: "410000",
        iso: "HA",
        name: "河南省",
        en: "Henan",
        is_municipality: false,
        cities: &[
            city!("410100", "郑州市", "Zhengzhou"),
            city!("410200", "开封市", "Kaifeng"),
            city!("410300", "洛阳市", "Luoyang"),
            city!("410400", "平顶山市", "Pingdingshan"),
            city!("410500", "安阳市", "Anyang"),
            city!("410600", "鹤壁市", "Hebi"),
            city!("410700", "新乡市", "Xinxiang"),
            city!("410800", "焦作市", "Jiaozuo"),
            city!("410900", "濮阳市", "Puyang"),
            city!("411000", "许昌市", "Xuchang"),
            city!("411100", "漯河市", "Luohe"),
            city!("411200", "三门峡市", "Sanmenxia"),
            city!("411300", "南阳市", "Nanyang"),
            city!("411400", "商丘市", "Shangqiu"),
            city!("411500", "信阳市", "Xinyang"),
            city!("411600", "周口市", "Zhoukou"),
            city!("411700", "驻马店市", "Zhumadian"),
            city!("419001", "济源市", "Jiyuan"),
        ],
    },
    ChinaProvinceDef {
        adcode: "420000",
        iso: "HB",
        name: "湖北省",
        en: "Hubei",
        is_municipality: false,
        cities: &[
            city!("420100", "武汉市", "Wuhan"),
            city!("420200", "黄石市", "Huangshi"),
            city!("420300", "十堰市", "Shiyan"),
            city!("420500", "宜昌市", "Yichang"),
            city!("420600", "襄阳市", "Xiangyang"),
            city!("420700", "鄂州市", "Ezhou"),
            city!("420800", "荆门市", "Jingmen"),
            city!("420900", "孝感市", "Xiaogan"),
            city!("421000", "荆州市", "Jingzhou"),
            city!("421100", "黄冈市", "Huanggang"),
            city!("421200", "咸宁市", "Xianning"),
            city!("421300", "随州市", "Suizhou"),
            city!("422800", "恩施土家族苗族自治州", "Enshi"),
            city!("429004", "仙桃市", "Xiantao"),
            city!("429005", "潜江市", "Qianjiang"),
            city!("429006", "天门市", "Tianmen"),
            city!("429021", "神农架林区", "Shennongjia"),
        ],
    },
    ChinaProvinceDef {
        adcode: "430000",
        iso: "HN",
        name: "湖南省",
        en: "Hunan",
        is_municipality: false,
        cities: &[
            city!("430100", "长沙市", "Changsha"),
            city!("430200", "株洲市", "Zhuzhou"),
            city!("430300", "湘潭市", "Xiangtan"),
            city!("430400", "衡阳市", "Hengyang"),
            city!("430500", "邵阳市", "Shaoyang"),
            city!("430600", "岳阳市", "Yueyang"),
            city!("430700", "常德市", "Changde"),
            city!("430800", "张家界市", "Zhangjiajie"),
            city!("430900", "益阳市", "Yiyang"),
            city!("431000", "郴州市", "Chenzhou"),
            city!("431100", "永州市", "Yongzhou"),
            city!("431200", "怀化市", "Huaihua"),
            city!("431300", "娄底市", "Loudi"),
            city!("433100", "湘西土家族苗族自治州", "Xiangxi"),
        ],
    },
    ChinaProvinceDef {
        adcode: "440000",
        iso: "GD",
        name: "广东省",
        en: "Guangdong",
        is_municipality: false,
        cities: &[
            city!("440100", "广州市", "Guangzhou"),
            city!("440200", "韶关市", "Shaoguan"),
            city!("440300", "深圳市", "Shenzhen"),
            city!("440400", "珠海市", "Zhuhai"),
            city!("440500", "汕头市", "Shantou"),
            city!("440600", "佛山市", "Foshan"),
            city!("440700", "江门市", "Jiangmen"),
            city!("440800", "湛江市", "Zhanjiang"),
            city!("440900", "茂名市", "Maoming"),
            city!("441200", "肇庆市", "Zhaoqing"),
            city!("441300", "惠州市", "Huizhou"),
            city!("441400", "梅州市", "Meizhou"),
            city!("441500", "汕尾市", "Shanwei"),
            city!("441600", "河源市", "Heyuan"),
            city!("441700", "阳江市", "Yangjiang"),
            city!("441800", "清远市", "Qingyuan"),
            city!("441900", "东莞市", "Dongguan"),
            city!("442000", "中山市", "Zhongshan"),
            city!("445100", "潮州市", "Chaozhou"),
            city!("445200", "揭阳市", "Jieyang"),
            city!("445300", "云浮市", "Yunfu"),
        ],
    },
    ChinaProvinceDef {
        adcode: "450000",
        iso: "GX",
        name: "广西壮族自治区",
        en: "Guangxi",
        is_municipality: false,
        cities: &[
            city!("450100", "南宁市", "Nanning"),
            city!("450200", "柳州市", "Liuzhou"),
            city!("450300", "桂林市", "Guilin"),
            city!("450400", "梧州市", "Wuzhou"),
            city!("450500", "北海市", "Beihai"),
            city!("450600", "防城港市", "Fangchenggang"),
            city!("450700", "钦州市", "Qinzhou"),
            city!("450800", "贵港市", "Guigang"),
            city!("450900", "玉林市", "Yulin"),
            city!("451000", "百色市", "Baise"),
            city!("451100", "贺州市", "Hezhou"),
            city!("451200", "河池市", "Hechi"),
            city!("451300", "来宾市", "Laibin"),
            city!("451400", "崇左市", "Chongzuo"),
        ],
    },
    ChinaProvinceDef {
        adcode: "460000",
        iso: "HI",
        name: "海南省",
        en: "Hainan",
        is_municipality: false,
        cities: &[
            city!("460100", "海口市", "Haikou"),
            city!("460200", "三亚市", "Sanya"),
            city!("460300", "三沙市", "Sansha"),
            city!("460400", "儋州市", "Danzhou"),
        ],
    },
    ChinaProvinceDef {
        adcode: "500000",
        iso: "CQ",
        name: "重庆市",
        en: "Chongqing",
        is_municipality: true,
        cities: &[],
    },
    ChinaProvinceDef {
        adcode: "510000",
        iso: "SC",
        name: "四川省",
        en: "Sichuan",
        is_municipality: false,
        cities: &[
            city!("510100", "成都市", "Chengdu"),
            city!("510300", "自贡市", "Zigong"),
            city!("510400", "攀枝花市", "Panzhihua"),
            city!("510500", "泸州市", "Luzhou"),
            city!("510600", "德阳市", "Deyang"),
            city!("510700", "绵阳市", "Mianyang"),
            city!("510800", "广元市", "Guangyuan"),
            city!("510900", "遂宁市", "Suining"),
            city!("511000", "内江市", "Neijiang"),
            city!("511100", "乐山市", "Leshan"),
            city!("511300", "南充市", "Nanchong"),
            city!("511400", "眉山市", "Meishan"),
            city!("511500", "宜宾市", "Yibin"),
            city!("511600", "广安市", "Guangan"),
            city!("511700", "达州市", "Dazhou"),
            city!("511800", "雅安市", "Yaan"),
            city!("511900", "巴中市", "Bazhong"),
            city!("512000", "资阳市", "Ziyang"),
            city!("513200", "阿坝藏族羌族自治州", "Aba"),
            city!("513300", "甘孜藏族自治州", "Garze"),
            city!("513400", "凉山彝族自治州", "Liangshan"),
        ],
    },
    ChinaProvinceDef {
        adcode: "520000",
        iso: "GZ",
        name: "贵州省",
        en: "Guizhou",
        is_municipality: false,
        cities: &[
            city!("520100", "贵阳市", "Guiyang"),
            city!("520200", "六盘水市", "Liupanshui"),
            city!("520300", "遵义市", "Zunyi"),
            city!("520400", "安顺市", "Anshun"),
            city!("520500", "毕节市", "Bijie"),
            city!("520600", "铜仁市", "Tongren"),
            city!("522300", "黔西南布依族苗族自治州", "Qianxinan"),
            city!("522600", "黔东南苗族侗族自治州", "Qiandongnan"),
            city!("522700", "黔南布依族苗族自治州", "Qiannan"),
        ],
    },
    ChinaProvinceDef {
        adcode: "530000",
        iso: "YN",
        name: "云南省",
        en: "Yunnan",
        is_municipality: false,
        cities: &[
            city!("530100", "昆明市", "Kunming"),
            city!("530300", "曲靖市", "Qujing"),
            city!("530400", "玉溪市", "Yuxi"),
            city!("530500", "保山市", "Baoshan"),
            city!("530600", "昭通市", "Zhaotong"),
            city!("530700", "丽江市", "Lijiang"),
            city!("530800", "普洱市", "Puer"),
            city!("530900", "临沧市", "Lincang"),
            city!("532300", "楚雄彝族自治州", "Chuxiong"),
            city!("532500", "红河哈尼族彝族自治州", "Honghe"),
            city!("532600", "文山壮族苗族自治州", "Wenshan"),
            city!("532800", "西双版纳傣族自治州", "Xishuangbanna"),
            city!("532900", "大理白族自治州", "Dali"),
            city!("533100", "德宏傣族景颇族自治州", "Dehong"),
            city!("533300", "怒江傈僳族自治州", "Nujiang"),
            city!("533400", "迪庆藏族自治州", "Diqing"),
        ],
    },
    ChinaProvinceDef {
        adcode: "540000",
        iso: "XZ",
        name: "西藏自治区",
        en: "Tibet",
        is_municipality: false,
        cities: &[
            city!("540100", "拉萨市", "Lhasa"),
            city!("540200", "日喀则市", "Xigaze"),
            city!("540300", "昌都市", "Qamdo"),
            city!("540400", "林芝市", "Nyingchi"),
            city!("540500", "山南市", "Shannan"),
            city!("540600", "那曲市", "Nagqu"),
            city!("542500", "阿里地区", "Ngari"),
        ],
    },
    ChinaProvinceDef {
        adcode: "610000",
        iso: "SN",
        name: "陕西省",
        en: "Shaanxi",
        is_municipality: false,
        cities: &[
            city!("610100", "西安市", "Xi'an"),
            city!("610200", "铜川市", "Tongchuan"),
            city!("610300", "宝鸡市", "Baoji"),
            city!("610400", "咸阳市", "Xianyang"),
            city!("610500", "渭南市", "Weinan"),
            city!("610600", "延安市", "Yanan"),
            city!("610700", "汉中市", "Hanzhong"),
            city!("610800", "榆林市", "Yulin"),
            city!("610900", "安康市", "Ankang"),
            city!("611000", "商洛市", "Shangluo"),
        ],
    },
    ChinaProvinceDef {
        adcode: "620000",
        iso: "GS",
        name: "甘肃省",
        en: "Gansu",
        is_municipality: false,
        cities: &[
            city!("620100", "兰州市", "Lanzhou"),
            city!("620200", "嘉峪关市", "Jiayuguan"),
            city!("620300", "金昌市", "Jinchang"),
            city!("620400", "白银市", "Baiyin"),
            city!("620500", "天水市", "Tianshui"),
            city!("620600", "武威市", "Wuwei"),
            city!("620700", "张掖市", "Zhangye"),
            city!("620800", "平凉市", "Pingliang"),
            city!("620900", "酒泉市", "Jiuquan"),
            city!("621000", "庆阳市", "Qingyang"),
            city!("621100", "定西市", "Dingxi"),
            city!("621200", "陇南市", "Longnan"),
            city!("622900", "临夏回族自治州", "Linxia"),
            city!("623000", "甘南藏族自治州", "Gannan"),
        ],
    },
    ChinaProvinceDef {
        adcode: "630000",
        iso: "QH",
        name: "青海省",
        en: "Qinghai",
        is_municipality: false,
        cities: &[
            city!("630100", "西宁市", "Xining"),
            city!("630200", "海东市", "Haidong"),
            city!("632200", "海北藏族自治州", "Haibei"),
            city!("632300", "黄南藏族自治州", "Huangnan"),
            city!("632500", "海南藏族自治州", "Hainan"),
            city!("632600", "果洛藏族自治州", "Golog"),
            city!("632700", "玉树藏族自治州", "Yushu"),
            city!("632800", "海西蒙古族藏族自治州", "Haixi"),
        ],
    },
    ChinaProvinceDef {
        adcode: "640000",
        iso: "NX",
        name: "宁夏回族自治区",
        en: "Ningxia",
        is_municipality: false,
        cities: &[
            city!("640100", "银川市", "Yinchuan"),
            city!("640200", "石嘴山市", "Shizuishan"),
            city!("640300", "吴忠市", "Wuzhong"),
            city!("640400", "固原市", "Guyuan"),
            city!("640500", "中卫市", "Zhongwei"),
        ],
    },
    ChinaProvinceDef {
        adcode: "650000",
        iso: "XJ",
        name: "新疆维吾尔自治区",
        en: "Xinjiang",
        is_municipality: false,
        cities: &[
            city!("650100", "乌鲁木齐市", "Urumqi"),
            city!("650200", "克拉玛依市", "Karamay"),
            city!("650400", "吐鲁番市", "Turpan"),
            city!("650500", "哈密市", "Hami"),
            city!("652300", "昌吉回族自治州", "Changji"),
            city!("652700", "博尔塔拉蒙古自治州", "Bortala"),
            city!("652800", "巴音郭楞蒙古自治州", "Bayingolin"),
            city!("652900", "阿克苏地区", "Aksu"),
            city!("653000", "克孜勒苏柯尔克孜自治州", "Kizilsu"),
            city!("653100", "喀什地区", "Kashgar"),
            city!("653200", "和田地区", "Hotan"),
            city!("654000", "伊犁哈萨克自治州", "Ili"),
            city!("654200", "塔城地区", "Tacheng"),
            city!("654300", "阿勒泰地区", "Altay"),
            city!("659001", "石河子市", "Shihezi"),
        ],
    },
    ChinaProvinceDef {
        adcode: "710000",
        iso: "TW",
        name: "台湾省",
        en: "Taiwan",
        is_municipality: false,
        cities: &[
            city!("710100", "台北市", "Taipei"),
            city!("710200", "高雄市", "Kaohsiung"),
            city!("710300", "台中市", "Taichung"),
            city!("710400", "台南市", "Tainan"),
            city!("710500", "新北市", "New Taipei"),
            city!("710600", "桃园市", "Taoyuan"),
        ],
    },
    ChinaProvinceDef {
        adcode: "810000",
        iso: "HK",
        name: "香港特别行政区",
        en: "Hong Kong",
        is_municipality: true,
        cities: &[],
    },
    ChinaProvinceDef {
        adcode: "820000",
        iso: "MO",
        name: "澳门特别行政区",
        en: "Macao",
        is_municipality: true,
        cities: &[],
    },
];

pub const GLOBAL_COUNTRIES: &[RegionCatalogGlobal] = &[
    RegionCatalogGlobal { value: "CN", name: "中国", en: "China", code: "CN", parent: None },
    RegionCatalogGlobal { value: "810000", name: "香港", en: "Hong Kong", code: "HK", parent: None },
    RegionCatalogGlobal { value: "710000", name: "台湾", en: "Taiwan", code: "TW", parent: None },
    RegionCatalogGlobal { value: "820000", name: "澳门", en: "Macao", code: "MO", parent: None },
    RegionCatalogGlobal { value: "US", name: "美国", en: "United States", code: "US", parent: None },
    RegionCatalogGlobal { value: "JP", name: "日本", en: "Japan", code: "JP", parent: None },
    RegionCatalogGlobal { value: "SG", name: "新加坡", en: "Singapore", code: "SG", parent: None },
    RegionCatalogGlobal { value: "KR", name: "韩国", en: "South Korea", code: "KR", parent: None },
    RegionCatalogGlobal { value: "DE", name: "德国", en: "Germany", code: "DE", parent: None },
    RegionCatalogGlobal { value: "GB", name: "英国", en: "United Kingdom", code: "GB", parent: None },
    RegionCatalogGlobal { value: "FR", name: "法国", en: "France", code: "FR", parent: None },
    RegionCatalogGlobal { value: "NL", name: "荷兰", en: "Netherlands", code: "NL", parent: None },
    RegionCatalogGlobal { value: "CA", name: "加拿大", en: "Canada", code: "CA", parent: None },
    RegionCatalogGlobal { value: "AU", name: "澳大利亚", en: "Australia", code: "AU", parent: None },
    RegionCatalogGlobal { value: "RU", name: "俄罗斯", en: "Russia", code: "RU", parent: None },
    RegionCatalogGlobal { value: "IN", name: "印度", en: "India", code: "IN", parent: None },
    RegionCatalogGlobal { value: "MY", name: "马来西亚", en: "Malaysia", code: "MY", parent: None },
    RegionCatalogGlobal { value: "TH", name: "泰国", en: "Thailand", code: "TH", parent: None },
    RegionCatalogGlobal { value: "VN", name: "越南", en: "Vietnam", code: "VN", parent: None },
];

/// Returns true if `s` is a valid 6-digit GB/T 2260 administrative code.
pub fn is_adcode(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_digit())
}

/// Checks whether a candidate IP's 6-digit `adcode` satisfies a 6-digit rule `adcode`:
/// - Province rule `XX0000` matches any `XX****` (e.g. `440000` matches `440305`).
/// - City rule `XXXX00` matches any `XXXX**` (e.g. `440300` matches `440305`).
/// - District/county-level rule `XXXXXX` matches exact 6 digits.
pub fn adcode_matches(rule_adcode: &str, candidate_adcode: &str) -> bool {
    let rule = rule_adcode.trim();
    let cand = candidate_adcode.trim();
    if !is_adcode(rule) || !is_adcode(cand) {
        return false;
    }
    if rule.ends_with("0000") {
        &cand[..2] == &rule[..2]
    } else if rule.ends_with("00") {
        &cand[..4] == &rule[..4]
    } else {
        cand == rule
    }
}

/// Strips Chinese administrative suffixes for fuzzy name comparison while preserving base name.
pub fn strip_china_admin_suffix(raw: &str) -> String {
    let mut s = raw
        .trim()
        .to_lowercase()
        .replace([' ', '\t', '\u{3000}', '\'', '’', '-', '_', '.', ',', '，'], "");
    const SUFFIXES: &[&str] = &[
        "特别行政区",
        "维吾尔自治区",
        "壮族自治区",
        "回族自治区",
        "哈萨克自治州",
        "蒙古族藏族自治州",
        "土家族苗族自治州",
        "布依族苗族自治州",
        "苗族侗族自治州",
        "哈尼族彝族自治州",
        "傣族景颇族自治州",
        "柯尔克孜自治州",
        "藏族羌族自治州",
        "朝鲜族自治州",
        "傈僳族自治州",
        "壮族苗族自治州",
        "蒙古自治州",
        "藏族自治州",
        "彝族自治州",
        "白族自治州",
        "傣族自治州",
        "回族自治州",
        "自治区",
        "自治州",
        "地区",
        "林区",
        "省",
        "市",
        "盟",
    ];
    for suffix in SUFFIXES {
        if s.ends_with(suffix) && s.len() > suffix.len() {
            s.truncate(s.len() - suffix.len());
            break;
        }
    }
    s
}

fn province_matches_text(prov: &ChinaProvinceDef, raw: &str, iso_hint: Option<&str>) -> bool {
    if let Some(iso) = iso_hint
        && iso.trim().eq_ignore_ascii_case(prov.iso)
    {
        return true;
    }
    let key = strip_china_admin_suffix(raw);
    if key.is_empty() {
        return false;
    }
    if key == strip_china_admin_suffix(prov.name) || key == strip_china_admin_suffix(prov.en) {
        return true;
    }
    // Common alternative spellings used by GeoLite2 / MaxMind / ip2region.
    match prov.adcode {
        "150000" => matches!(key.as_str(), "neimongol" | "neimenggu" | "innermongolia"),
        "540000" => matches!(key.as_str(), "xizang" | "tibet"),
        "650000" => matches!(key.as_str(), "xinjiang" | "xinjianguygur" | "xinjianguyghur"),
        "450000" => matches!(key.as_str(), "guangxi" | "guangxizhuang"),
        "640000" => matches!(key.as_str(), "ningxia" | "ningxiahui"),
        "810000" => matches!(key.as_str(), "hongkong" | "hk"),
        "820000" => matches!(key.as_str(), "macao" | "macau" | "mo"),
        "710000" => matches!(key.as_str(), "taiwan" | "tw"),
        _ => false,
    }
}

fn city_matches_text(city: &ChinaCityDef, raw: &str) -> bool {
    let key = strip_china_admin_suffix(raw);
    if key.is_empty() {
        return false;
    }
    if key == strip_china_admin_suffix(city.name) || key == strip_china_admin_suffix(city.en) {
        return true;
    }
    // Common MaxMind / pinyin variants.
    match city.adcode {
        "141100" => key == "luliang",
        "150100" => key == "huhehaote",
        "150600" => key == "eerduosi",
        "230100" => key == "haerbin",
        "350200" => key == "amoy",
        "440100" => key == "canton",
        "540100" => key == "lasa",
        "540200" => key == "shigatse" || key == "rikaze",
        "540300" => key == "changdu",
        "540400" => key == "linzhi",
        "540600" => key == "naqu",
        "610100" => key == "xian",
        "650100" => key == "wulumuqi" || key == "ueruemqi",
        "653100" => key == "kashi",
        "653200" => key == "hetian",
        "654000" => key == "yili",
        _ => false,
    }
}

/// Resolves a Chinese `(province, city, province_iso)` tuple into an exact 6-digit `adcode`.
/// Disambiguates homonym cities (e.g. `台州 331000` vs `泰州 321200`, `福州 350100` vs `抚州 361000`,
/// `苏州 320500` vs `宿州 341300`) using the province context.
pub fn resolve_china_adcode(
    province: Option<&str>,
    city: Option<&str>,
    province_iso: Option<&str>,
) -> Option<&'static str> {
    let prov = CHINA_PROVINCES.iter().find(|p| {
        province.is_some_and(|raw| province_matches_text(p, raw, province_iso))
            || (province.is_none()
                && province_iso.is_some_and(|iso| iso.trim().eq_ignore_ascii_case(p.iso)))
    });

    if let Some(prov) = prov {
        if prov.is_municipality {
            return Some(prov.adcode);
        }
        if let Some(city_raw) = city {
            if let Some(matched_city) = prov.cities.iter().find(|c| city_matches_text(c, city_raw)) {
                return Some(matched_city.adcode);
            }
        }
        return Some(prov.adcode);
    }

    // No province matched (e.g. direct-controlled city passed only in `city`, or unique city name).
    if let Some(city_raw) = city {
        if let Some(muni) = CHINA_PROVINCES
            .iter()
            .find(|p| p.is_municipality && province_matches_text(p, city_raw, None))
        {
            return Some(muni.adcode);
        }
        let mut matches = CHINA_PROVINCES
            .iter()
            .flat_map(|p| p.cities.iter())
            .filter(|c| city_matches_text(c, city_raw));
        let first = matches.next();
        // Only resolve city without province when the city name is globally unique!
        if let Some(city_def) = first
            && matches.next().is_none()
        {
            return Some(city_def.adcode);
        }
    }

    None
}

/// Looks up a province or city definition by its 6-digit `adcode`.
pub fn lookup_by_adcode(
    adcode: &str,
) -> Option<(&'static ChinaProvinceDef, Option<&'static ChinaCityDef>)> {
    let code = adcode.trim();
    if !is_adcode(code) {
        return None;
    }
    let prov_prefix = &code[..2];
    let prov = CHINA_PROVINCES
        .iter()
        .find(|p| &p.adcode[..2] == prov_prefix)?;
    if code.ends_with("0000") || prov.is_municipality {
        return Some((prov, None));
    }
    let city = prov
        .cities
        .iter()
        .find(|c| c.adcode == code || (c.adcode.ends_with("00") && &c.adcode[..4] == &code[..4]));
    Some((prov, city))
}

/// Looks up the English name of a Chinese province or city when translating raw Chinese records.
pub fn lookup_china_english_name(
    province_hint: Option<&str>,
    raw: &str,
) -> Option<&'static str> {
    if let Some(prov) = CHINA_PROVINCES
        .iter()
        .find(|p| province_matches_text(p, raw, None))
        && province_hint.is_none()
    {
        return Some(prov.en);
    }
    if let Some(prov_raw) = province_hint
        && let Some(prov) = CHINA_PROVINCES
            .iter()
            .find(|p| province_matches_text(p, prov_raw, None))
        && let Some(city) = prov.cities.iter().find(|c| city_matches_text(c, raw))
    {
        return Some(city.en);
    }
    for prov in CHINA_PROVINCES {
        if province_matches_text(prov, raw, None) {
            return Some(prov.en);
        }
        if let Some(city) = prov.cities.iter().find(|c| city_matches_text(c, raw)) {
            return Some(city.en);
        }
    }
    None
}

/// Builds the full region catalog payload served to the Web UI and API clients.
pub fn build_region_catalog() -> RegionCatalogResponse {
    let provinces = CHINA_PROVINCES
        .iter()
        .map(|prov| RegionCatalogProvince {
            adcode: prov.adcode,
            iso: prov.iso,
            name: prov.name,
            short_name: short_display_name(prov.name),
            en: prov.en,
            is_municipality: prov.is_municipality,
            cities: prov
                .cities
                .iter()
                .map(|c| RegionCatalogCity {
                    adcode: c.adcode,
                    name: c.name,
                    short_name: short_display_name(c.name),
                    en: c.en,
                })
                .collect(),
        })
        .collect();

    RegionCatalogResponse {
        provinces,
        countries: GLOBAL_COUNTRIES.to_vec(),
    }
}

fn short_display_name(full: &str) -> String {
    for suffix in [
        "特别行政区",
        "维吾尔自治区",
        "壮族自治区",
        "回族自治区",
        "自治区",
        "省",
        "市",
    ] {
        if let Some(stripped) = full.strip_suffix(suffix)
            && !stripped.is_empty()
        {
            return stripped.to_string();
        }
    }
    full.to_string()
}
