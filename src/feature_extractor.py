import pefile
import hashlib
import os
import math
import pandas as pd

print("TEST: Python is starting....") # Commented out to reduce noise

def get_pe_header_features(file_path):
    # Extracts a comprehensive set of static features from a PE file.
    features = {}
    pe = None 
    try:
        pe = pefile.PE(file_path, fast_load=True)

        # Basic File Info
        features['size'] = os.path.getsize(file_path)

        # PE Header Features
        features['machine'] = pe.FILE_HEADER.Machine
        features['size_of_optional_header'] = pe.FILE_HEADER.SizeOfOptionalHeader
        features['characteristics'] = pe.FILE_HEADER.Characteristics
        features['major_linker_version'] = pe.OPTIONAL_HEADER.MajorLinkerVersion
        features['size_of_code'] = pe.OPTIONAL_HEADER.SizeOfCode
        features['size_of_initialized_data'] = pe.OPTIONAL_HEADER.SizeOfInitializedData
        features['size_of_uninitialized_data'] = pe.OPTIONAL_HEADER.SizeOfUninitializedData
        features['address_of_entry_point'] = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        features['base_of_code'] = pe.OPTIONAL_HEADER.BaseOfCode
        
        try:
            features['base_of_data'] = pe.OPTIONAL_HEADER.BaseOfData
        except AttributeError:
            features['base_of_data'] = 0

        features['image_base'] = pe.OPTIONAL_HEADER.ImageBase
        features['section_alignment'] = pe.OPTIONAL_HEADER.SectionAlignment
        features['file_alignment'] = pe.OPTIONAL_HEADER.FileAlignment
        features['major_os_version'] = pe.OPTIONAL_HEADER.MajorOperatingSystemVersion
        features['size_of_image'] = pe.OPTIONAL_HEADER.SizeOfImage
        features['size_of_headers'] = pe.OPTIONAL_HEADER.SizeOfHeaders
        features['checksum'] = pe.OPTIONAL_HEADER.CheckSum
        features['subsystem'] = pe.OPTIONAL_HEADER.Subsystem
        features['dll_characteristics'] = pe.OPTIONAL_HEADER.DllCharacteristics

        # Section Features
        features['number_of_sections'] = len(pe.sections)
        if pe.sections:
            entropies = [s.get_entropy() for s in pe.sections]
            features['mean_entropy'] = sum(entropies) / len(entropies)
            features['max_entropy'] = max(entropies)
            features['min_entropy'] = min(entropies)
        else:
            features['mean_entropy'] = 0
            features['max_entropy'] = 0
            features['min_entropy'] = 0

        # Import Features
        try:
            features['number_of_imports'] = len(pe.DIRECTORY_ENTRY_IMPORT)
        except AttributeError:
            features['number_of_imports'] = 0

        try:
            features['number_of_exports'] = len(pe.DIRECTORY_ENTRY_EXPORT.symbols)
        except AttributeError:
            features['number_of_exports'] = 0

        return features

    except (pefile.PEFormatError, AttributeError, IndexError, Exception) as e:
        return None
    finally:
        # --- CRITICAL FIX: RELEASE FILE HANDLE ---
        if pe:
            pe.close()

def process_directory(directory_path, label):
    all_features = []
    print(f"Processing directory: {directory_path}")
    
    if not os.path.exists(directory_path):
        print(f"Warning: Directory not found - {directory_path}")
        return []

    for filename in os.listdir(directory_path):
        file_path = os.path.join(directory_path, filename)
        if os.path.isfile(file_path):
            if not filename.lower().endswith(('.exe', '.dll', '.scr')):
                continue
                
            features = get_pe_header_features(file_path)
            if features:
                features['Class'] = label
                all_features.append(features)
    return all_features

if __name__ == '__main__':
    print("--- Feature Extraction Started ---")
    
    # Paths (ensure these match your local setup if running standalone)
    benign_path = r'C:\Users\Manesh\Desktop\New folder\XRD_pro\data\raw\benign'
    ransomware_path = r'C:\Users\Manesh\Desktop\New folder\XRD_pro\data\raw\ransomware'
    output_path = r'C:\Users\Manesh\Desktop\New folder\XRD_pro\data\processed\features.csv'
    
    # ... (rest of main block logic same as before) ...
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    benign_data = process_directory(benign_path, 0) 
    ransom_data = process_directory(ransomware_path, 1) 
    
    if not benign_data and not ransom_data:
        print("No data found! Please add .exe files to data/raw/benign and data/raw/ransomware")
    else:
        df = pd.DataFrame(benign_data + ransom_data)
        df.fillna(0, inplace=True)
        df.to_csv(output_path, index=False)
        print(f"Success! Dataset saved to {output_path} with {len(df)} samples.")