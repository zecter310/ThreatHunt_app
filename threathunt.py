from pymisp import PyMISP
import ipaddress
import requests
import json

misp_url = "https://10.81.36.10"
misp_key = "d2QibEN2ImxQaryV52o7RREwPs55VgSoJyf9duAS"
misp_verifycert = False 

def save_dict2json(dt):
	try:
		with open("output.json",'w') as f:
			json.dump(dt, f)
	except Exception as e:
		print(f"Error: {str(e)}")


def is_valid_ip(ip_str):
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False
    		
def check_misp(ioc):
	misp_url = "https://10.81.36.10"
	misp_key = "d2QibEN2ImxQaryV52o7RREwPs55VgSoJyf9duAS"
	misp_verifycert = False
	
	misp = PyMISP(misp_url, misp_key, misp_verifycert,debug=False)
	search_result_1 = misp.search("attributes", type_attribute="ip-src|port", value=ioc)
	search_result_2 = misp.search("attributes", type_attribute="ip-dst|port", value=ioc)
	search_result_3 = misp.search("attributes", type_attribute="ip-src", value=ioc)
	search_result_4 = misp.search("attributes", type_attribute="ip-dst", value=ioc)
	search_result_5 = misp.search("attributes", type_attribute="domain", value=ioc)
	
	if (is_valid_ip(ioc)):
		if (len(search_result_1['Attribute']) > 0) or (len(search_result_2['Attribute']) > 0) or (len(search_result_3['Attribute']) > 0) or (len(search_result_4['Attribute']) > 0) :
			return 1
		else:
			return 0
	else:
		if (len(search_result_5['Attribute']) > 0):
			return 1
		else:
			return 0

def check_abuse(ioc):
	API_KEY = '3be8cb49d0627674d774460dc224d7f7744ca6ef301968a37739c7e4f69e4057bfe367c1516e8114'
	BASE_URL = 'https://api.abuseipdb.com/api/v2/check'
	headers = {
        'Key': API_KEY,
        'Accept': 'application/json'
    }
	params = {
        'ipAddress': ioc,
        'maxAgeInDays': 90,
        'verbose': ''
    }

	try:
		response = requests.get(BASE_URL, headers=headers, params=params)
		response.raise_for_status() 
		result = response.json()['data']
		result = result['abuseConfidenceScore']
		if result > 40:
			return 1
		else:
			return 0
    
	except requests.exceptions.HTTPError as http_err:
		return {'error': f'HTTP error occurred: {http_err}'}
	except requests.exceptions.RequestException as err:
		return {'error': f'Error occurred: {err}'}

def check_otx(ioc):
	API_KEY = '4d8376fda05d76585974e87efc79e89e18cfa74b57ec782bfc65a77d763657ea'
	BASE_URL = 'https://otx.alienvault.com/api/v1'

	url = f"{BASE_URL}/indicators/IPv4/{ioc}/general"
	headers = {
        'API_KEY': API_KEY
    }
	try:
		response = requests.get(url, headers=headers, timeout=10)
		response.raise_for_status()
		result = response.json()
		result = result.get('pulse_info', {}).get('count', 0)
		if result > 1:
			return 1
		else:
			return 0
    
	except requests.exceptions.HTTPError as http_err:
		if response.status_code == 429:
			return {"error": "API rate limit exceeded"}
		return {"error": f"HTTP error: {http_err}"}
	except requests.exceptions.RequestException as req_err:
		return {"error": f"Request error: {req_err}"}
	except Exception as e:
		return {"error": f"Unexpected error: {str(e)}"}

def get_ip_info(ip):
	VT_BASE_URL = "https://www.virustotal.com/api/v3/ip_addresses/{}"
	headers = {
		"x-apikey": "85a3de55740aa781cf3fc09f197b98d5de396f1ab15ac81b1a25fd363cb0dc57"
	}
	try:
		response = requests.get(VT_BASE_URL.format(ip), headers=headers, timeout=10)
		if response.status_code == 200:
			data = response.json()
			attributes = data.get("data", {}).get("attributes", {})
			num_mal = attributes.get("last_analysis_stats", {}).get("malicious","")
			is_mal = "False"
			if num_mal != 0:
				is_mal = "True"
			if is_mal == "True":
				return 1
			else:
				return 0
		else:
			return {"error": f"HTTP {response.status_code}"}
	except Exception as e:
		return {"error": str(e)}

#print(check_misp("193.143.1.10"))
ip_to_check = ['80.94.95.15','8.8.8.8','148.66.16.226']
with open('output.json', 'r') as file:
	data = json.load(file)
for ip in ip_to_check:
	if ip not in data:
		result_otx = check_otx(ip)	
		result_abuse = check_abuse(ip)
		result = result_abuse or result_otx
		data[ip] = result
save_dict2json(data)
